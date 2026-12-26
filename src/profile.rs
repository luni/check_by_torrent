//! Storage IO profiles.
//!
//! A profile supplies the default reader implementation. Explicit `--io-mode`
//! continues to win over the profile; `Auto` inspects the block devices
//! backing the data root and resolves to `Hdd` (all leaves rotational),
//! `Ssd` (all confidently non-rotational) or `Balanced` (virtual, mixed or
//! uninspectable storage).

use clap::ValueEnum;

use crate::cli::IoMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum IoProfile {
    /// Inspect the backing storage and pick hdd, ssd or balanced.
    #[default]
    Auto,
    /// Keep the traditional adaptive reader selection.
    Balanced,
    /// Rotational storage: one sequential read stream, hashing in parallel.
    Hdd,
    /// Non-rotational storage: independent positioned reads.
    Ssd,
}

impl IoProfile {
    /// Resolve `Auto` without consulting storage.
    pub fn effective(self) -> Self {
        match self {
            Self::Auto => Self::Balanced,
            p => p,
        }
    }

    /// Resolve `Auto` by probing the block devices backing `paths`. Explicit
    /// profiles pass through unchanged.
    pub fn resolve<P: AsRef<std::path::Path>>(self, paths: &[P]) -> Self {
        match self {
            Self::Auto => detect(paths),
            p => p,
        }
    }

    /// Reader default for this profile when `--io-mode` is not explicit.
    /// Rotational storage wants a single sequential stream feeding parallel
    /// hashers; everywhere else keeps the previous adaptive choice.
    pub fn default_io_mode(self, jobs: usize) -> IoMode {
        match self.effective() {
            Self::Hdd => IoMode::Buffered,
            _ => {
                if jobs > 1 {
                    IoMode::Parallel
                } else {
                    IoMode::Buffered
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn detect<P: AsRef<std::path::Path>>(paths: &[P]) -> IoProfile {
    use std::os::unix::fs::MetadataExt;
    let mut devs = Vec::new();
    for path in paths {
        // The empty path means the current directory throughout this crate
        // (a bare torrent filename has an empty parent); metadata("") fails.
        let path = path.as_ref();
        let path = if path.as_os_str().is_empty() {
            std::path::Path::new(".")
        } else {
            path
        };
        if let Ok(meta) = std::fs::metadata(path) {
            let dev = gnu_dev_split(meta.dev());
            // Virtual filesystems (btrfs, overlayfs, fuse) report an st_dev
            // with no /sys/dev/block entry, hiding the backing block device.
            // Fall back to the mount table: the mount source is a real block
            // device whose rdev resolves in sysfs.
            if sysfs_dev_exists(std::path::Path::new("/sys"), dev) {
                devs.push(dev);
            } else if let Some(fallback) = mount_table_dev(path) {
                devs.push(fallback);
            }
        }
    }
    detect_devs(std::path::Path::new("/sys"), &devs)
}

#[cfg(target_os = "linux")]
fn sysfs_dev_exists(sys_root: &std::path::Path, dev: (u64, u64)) -> bool {
    sys_root
        .join("dev/block")
        .join(format!("{}:{}", dev.0, dev.1))
        .exists()
}

/// Unescape octal sequences (\040 space etc) used in /proc/self/mounts.
#[cfg(target_os = "linux")]
fn unescape_mount_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let oct: String = chars.by_ref().take(3).collect();
            if let Ok(v) = u8::from_str_radix(&oct, 8) {
                out.push(v as char);
                continue;
            }
            out.push('\\');
            out.push_str(&oct);
        } else {
            out.push(c);
        }
    }
    out
}

/// Resolve the block device backing `path` through /proc/self/mounts: longest
/// mount-point prefix wins, its source device is stat'ed for rdev.
#[cfg(target_os = "linux")]
fn mount_table_dev(path: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let canonical = canonical.to_str()?;
    let table = std::fs::read_to_string("/proc/self/mounts").ok()?;
    let mut best: Option<(usize, String)> = None;
    for line in table.lines() {
        let mut fields = line.split_whitespace();
        let (Some(dev), Some(mountpoint)) = (fields.next(), fields.next()) else {
            continue;
        };
        let mountpoint = unescape_mount_field(mountpoint);
        let matches = canonical == mountpoint
            || (canonical.starts_with(&mountpoint)
                && canonical[mountpoint.len()..].starts_with('/')
                && !mountpoint.ends_with('/'))
            || mountpoint == "/";
        if matches {
            let len = mountpoint.len();
            if best.as_ref().is_none_or(|(l, _)| len > *l) {
                best = Some((len, unescape_mount_field(dev)));
            }
        }
    }
    let (_, dev) = best?;
    let meta = std::fs::metadata(&dev)
        .or_else(|_| {
            // some systems record bare device names; resolve those through /dev
            if dev.starts_with('/') {
                std::fs::metadata(&dev)
            } else {
                std::fs::metadata(format!("/dev/{dev}"))
            }
        })
        .ok()?;
    Some(gnu_dev_split(meta.rdev()))
}

#[cfg(not(target_os = "linux"))]
fn detect<P: AsRef<std::path::Path>>(_paths: &[P]) -> IoProfile {
    IoProfile::Balanced
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiskClass {
    Rotational,
    NonRotational,
    Unknown,
}

/// glibc dev_t encoding: major in bits 8-19 and 32+, minor in bits 0-7 and
/// 12-31. Matches the `major()`/`minor()` macros without a libc dependency.
#[cfg(target_os = "linux")]
fn gnu_dev_split(dev: u64) -> (u64, u64) {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    (major, minor)
}

/// Classify each `(major, minor)` filesystem device under `sys_root` and
/// merge the leaf verdicts. Kept separate from path resolution so tests can
/// feed a synthetic sysfs tree and device numbers.
#[cfg(target_os = "linux")]
fn detect_devs(sys_root: &std::path::Path, devs: &[(u64, u64)]) -> IoProfile {
    use std::collections::HashSet;
    let mut classes = Vec::new();
    let mut visited = HashSet::new();
    for &(maj, min) in devs {
        classify_dev(sys_root, maj, min, &mut classes, &mut visited);
    }
    if classes.is_empty() {
        return IoProfile::Balanced;
    }
    if classes.iter().all(|c| *c == DiskClass::Rotational) {
        IoProfile::Hdd
    } else if classes.iter().all(|c| *c == DiskClass::NonRotational) {
        IoProfile::Ssd
    } else {
        IoProfile::Balanced
    }
}

/// Resolve `/sys/dev/block/maj:min` to its whole-disk node and classify it.
#[cfg(target_os = "linux")]
fn classify_dev(
    sys_root: &std::path::Path,
    maj: u64,
    min: u64,
    out: &mut Vec<DiskClass>,
    visited: &mut std::collections::HashSet<std::path::PathBuf>,
) {
    let link = sys_root.join("dev/block").join(format!("{maj}:{min}"));
    let devpath = match std::fs::canonicalize(&link) {
        Ok(p) => p,
        Err(_) => {
            out.push(DiskClass::Unknown);
            return;
        }
    };
    match disk_node(&devpath, sys_root) {
        Some(node) => classify_node(sys_root, &node, 0, out, visited),
        None => out.push(DiskClass::Unknown),
    }
}

/// Classify a resolved disk node: recurse through `slaves/` for stacked
/// devices (md, dm, bcache) or take the leaf verdict. `visited` guards the
/// cycle md allows between members.
#[cfg(target_os = "linux")]
fn classify_node(
    sys_root: &std::path::Path,
    node: &std::path::Path,
    depth: u8,
    out: &mut Vec<DiskClass>,
    visited: &mut std::collections::HashSet<std::path::PathBuf>,
) {
    if depth > 8 || !visited.insert(node.to_path_buf()) {
        return;
    }
    let members: Vec<std::path::PathBuf> = std::fs::read_dir(node.join("slaves"))
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter_map(|e| std::fs::canonicalize(e.path()).ok())
                .collect()
        })
        .unwrap_or_default();
    if members.is_empty() {
        out.push(classify_leaf(node));
        return;
    }
    for m in members {
        match disk_node(&m, sys_root) {
            Some(member) => classify_node(sys_root, &member, depth + 1, out, visited),
            None => out.push(DiskClass::Unknown),
        }
    }
}

/// Walk a device path upward to the ancestor that owns a `queue/` directory
/// (the whole-disk node; partitions don't have one). Stops at `sys_root`.
#[cfg(target_os = "linux")]
fn disk_node(devpath: &std::path::Path, sys_root: &std::path::Path) -> Option<std::path::PathBuf> {
    let mut cur = Some(devpath);
    while let Some(p) = cur {
        if p.join("queue").is_dir() {
            return Some(p.to_path_buf());
        }
        if p == sys_root || p == std::path::Path::new("/") {
            return None;
        }
        cur = p.parent();
    }
    None
}

/// Leaf verdict for a whole-disk sysfs node. Virtual devices are always
/// `Unknown`: hypervisors misreport `queue/rotational`.
#[cfg(target_os = "linux")]
fn classify_leaf(node: &std::path::Path) -> DiskClass {
    let name = node
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let path = node.to_string_lossy();
    if path.contains("/virtio")
        || path.contains("/vmbus")
        || name.starts_with("vd")
        || name.starts_with("xvd")
        || name.starts_with("nbd")
        || name.starts_with("rbd")
        || name.starts_with("zram")
        || name.starts_with("loop")
        || name.starts_with("sr")
    {
        return DiskClass::Unknown;
    }
    for attr in ["device/vendor", "device/model"] {
        if let Ok(s) = std::fs::read_to_string(node.join(attr)) {
            let s = s.to_ascii_uppercase();
            if s.contains("QEMU")
                || s.contains("VBOX")
                || s.contains("VMWARE")
                || s.contains("VIRTUAL")
                || s.contains("MSFT")
            {
                return DiskClass::Unknown;
            }
        }
    }
    match std::fs::read_to_string(node.join("queue/rotational"))
        .map(|s| s.trim().to_string())
        .as_deref()
    {
        Ok("1") => DiskClass::Rotational,
        Ok("0") => DiskClass::NonRotational,
        _ => DiskClass::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::IoMode;

    #[test]
    fn profile_defaults() {
        assert_eq!(IoProfile::Auto.effective(), IoProfile::Balanced);
        assert_eq!(IoProfile::Hdd.default_io_mode(8), IoMode::Buffered);
        assert_eq!(IoProfile::Hdd.default_io_mode(1), IoMode::Buffered);
        assert_eq!(IoProfile::Ssd.default_io_mode(8), IoMode::Parallel);
        assert_eq!(IoProfile::Ssd.default_io_mode(1), IoMode::Buffered);
        assert_eq!(IoProfile::Balanced.default_io_mode(8), IoMode::Parallel);
        assert_eq!(IoProfile::Balanced.default_io_mode(1), IoMode::Buffered);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[cfg(target_os = "linux")]
    fn mount_field_unescaping() {
        assert_eq!(unescape_mount_field("/media/My\\040Docs"), "/media/My Docs");
        assert_eq!(unescape_mount_field("plain"), "plain");
        assert_eq!(unescape_mount_field("a\\011b"), "a\tb");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn mount_table_resolves_root() {
        // every linux system has / mounted; resolution must yield some device
        assert!(mount_table_dev(std::path::Path::new("/")).is_some());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn empty_path_means_current_directory() {
        assert_eq!(detect(&[""]), detect(&["."]));
    }

    #[cfg(target_os = "linux")]
    mod detect {
        use super::super::*;
        use std::os::unix::fs::symlink;
        use std::path::{Path, PathBuf};

        /// Minimal sysfs layout: devices tree plus /dev/block links whose
        /// relative targets resolve inside the fixture.
        struct FakeSys {
            root: PathBuf,
        }

        impl FakeSys {
            fn new(tag: &str) -> Self {
                let root = std::env::temp_dir().join(format!(
                    "ioprofile_sys_{}_{}",
                    tag,
                    std::process::id()
                ));
                let _ = std::fs::remove_dir_all(&root);
                std::fs::create_dir_all(root.join("dev/block")).unwrap();
                FakeSys { root }
            }

            /// A whole-disk node under devices/, returning its devices-path.
            fn disk(&self, at: &str, rotational: Option<u8>) -> PathBuf {
                let p = self.root.join("devices").join(at);
                std::fs::create_dir_all(p.join("queue")).unwrap();
                if let Some(r) = rotational {
                    std::fs::write(p.join("queue/rotational"), format!("{r}\n")).unwrap();
                }
                p
            }

            /// Partition node: lives under the disk path, has no queue dir.
            fn partition(&self, disk: &Path, name: &str) -> PathBuf {
                let p = disk.join(name);
                std::fs::create_dir_all(&p).unwrap();
                p
            }

            /// `dev/block/<maj>:<min>` symlink pointing at a devices path.
            fn dev(&self, maj: u64, min: u64, target: &Path) {
                let rel = pathdiff(target, &self.root.join("dev/block"));
                symlink(rel, self.root.join(format!("dev/block/{maj}:{min}"))).unwrap();
            }

            fn slave(&self, disk: &Path, name: &str, target: &Path) {
                let slaves = disk.join("slaves");
                std::fs::create_dir_all(&slaves).unwrap();
                symlink(pathdiff(target, &slaves), slaves.join(name)).unwrap();
            }

            fn detect(&self, devs: &[(u64, u64)]) -> IoProfile {
                detect_devs(&self.root, devs)
            }
        }

        impl Drop for FakeSys {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.root);
            }
        }

        /// Relative symlink target from `link_dir` to `target` (fixture paths
        /// share the tempdir root, so `..` segments are sufficient).
        fn pathdiff(target: &Path, link_dir: &Path) -> PathBuf {
            let t: Vec<_> = target.components().collect();
            let l: Vec<_> = link_dir.components().collect();
            let common = t.iter().zip(l.iter()).take_while(|(a, b)| a == b).count();
            let mut out = PathBuf::new();
            for _ in common..l.len() {
                out.push("..");
            }
            for c in &t[common..] {
                out.push(c);
            }
            out
        }

        #[test]
        fn rotational_disk_is_hdd() {
            let sys = FakeSys::new("hdd");
            let sda = sys.disk("pci/ata1/block/sda", Some(1));
            let sda1 = sys.partition(&sda, "sda1");
            sys.dev(8, 1, &sda1);
            assert_eq!(sys.detect(&[(8, 1)]), IoProfile::Hdd);
        }

        #[test]
        fn nonrotational_disk_is_ssd() {
            let sys = FakeSys::new("ssd");
            let nvme = sys.disk("pci/nvme0/nvme0n1", Some(0));
            let p1 = sys.partition(&nvme, "nvme0n1p1");
            sys.dev(259, 1, &p1);
            assert_eq!(sys.detect(&[(259, 1)]), IoProfile::Ssd);
        }

        #[test]
        fn raid_over_nonrotational_members_is_ssd() {
            let sys = FakeSys::new("mdssd");
            let n1 = sys.disk("pci/nvme0/nvme0n1", Some(0));
            let n2 = sys.disk("pci/nvme1/nvme1n1", Some(0));
            let p1 = sys.partition(&n1, "nvme0n1p2");
            let p2 = sys.partition(&n2, "nvme1n1p2");
            let md = sys.disk("virtual/block/md1", Some(0));
            sys.slave(&md, "nvme0n1p2", &p1);
            sys.slave(&md, "nvme1n1p2", &p2);
            sys.dev(9, 1, &md);
            assert_eq!(sys.detect(&[(9, 1)]), IoProfile::Ssd);
        }

        #[test]
        fn raid_mixed_members_is_balanced() {
            let sys = FakeSys::new("mdmix");
            let ssd = sys.disk("pci/nvme0/nvme0n1", Some(0));
            let hdd = sys.disk("pci/ata1/block/sda", Some(1));
            let p1 = sys.partition(&ssd, "nvme0n1p2");
            let p2 = sys.partition(&hdd, "sda2");
            let md = sys.disk("virtual/block/md1", None);
            sys.slave(&md, "nvme0n1p2", &p1);
            sys.slave(&md, "sda2", &p2);
            sys.dev(9, 1, &md);
            assert_eq!(sys.detect(&[(9, 1)]), IoProfile::Balanced);
        }

        #[test]
        fn virtual_devices_are_never_concrete() {
            let sys = FakeSys::new("virt");
            // virtio reports rotational=0 even when host-backed by a spindle
            let vda = sys.disk("pci/virtio0/block/vda", Some(0));
            sys.dev(254, 0, &vda);
            assert_eq!(sys.detect(&[(254, 0)]), IoProfile::Balanced);
        }

        #[test]
        fn qemu_disk_vendor_is_virtual() {
            let sys = FakeSys::new("qemu");
            let sda = sys.disk("pci/host0/target0/block/sda", Some(0));
            std::fs::create_dir_all(sda.join("device")).unwrap();
            std::fs::write(sda.join("device/model"), "QEMU HARDDISK   \n").unwrap();
            sys.dev(8, 0, &sda);
            assert_eq!(sys.detect(&[(8, 0)]), IoProfile::Balanced);
        }

        #[test]
        fn unknown_and_empty_devs_are_balanced() {
            let sys = FakeSys::new("unk");
            assert_eq!(sys.detect(&[]), IoProfile::Balanced);
            assert_eq!(sys.detect(&[(250, 7)]), IoProfile::Balanced);
        }

        #[test]
        fn multiple_hdd_devs_stay_hdd() {
            let sys = FakeSys::new("twohdd");
            let a = sys.disk("pci/ata1/block/sda", Some(1));
            let b = sys.disk("pci/ata2/block/sdb", Some(1));
            sys.dev(8, 0, &a);
            sys.dev(8, 16, &b);
            assert_eq!(sys.detect(&[(8, 0), (8, 16)]), IoProfile::Hdd);
        }
    }
}
