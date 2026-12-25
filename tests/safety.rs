//! Rejection and containment tests: malformed metadata, unsafe paths,
//! symlink escapes, prefix validation.

mod common;

use std::fs;
use std::path::Path;

use common::*;

fn write_raw(dir: &Path, name: &str, data: &[u8]) -> std::path::PathBuf {
    let path = dir.join(name);
    fs::write(&path, data).unwrap();
    path
}

#[test]
fn trailing_bencode_data_is_rejected() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let (torrent, _) = single_file(dir, "test.bin", b"data", 4096);
    let mut raw = read(&torrent);
    raw.extend_from_slice(b"trailing");
    fs::write(&torrent, &raw).unwrap();

    let out = torsum(dir, ["test.torrent", "--no-progress"]);
    assert_eq!(out.code, 1);
    assert!(out.stderr.contains("Error:"));
}

#[test]
fn duplicate_dict_keys_are_rejected() {
    let tmp = tmpdir();
    let dir = tmp.path();
    // d4:infod4:name1:a4:name1:bee
    let torrent = write_raw(
        dir,
        "dup.torrent",
        b"d4:infod4:name1:a4:name1:be6:lengthi1e12:piece lengthi4e6:pieces0:ee",
    );
    let out = torsum(dir, [torrent.as_os_str(), "--no-progress".as_ref()]);
    assert_eq!(out.code, 1);
    assert!(out.stderr.contains("duplicate"));
}

#[test]
fn hash_count_mismatch_is_rejected() {
    let tmp = tmpdir();
    let dir = tmp.path();
    // length 5 needs 1 piece (20 bytes); provide 40.
    let mut data = Vec::new();
    data.extend_from_slice(b"d4:infod4:name1:x6:lengthi5e12:piece lengthi16384e6:pieces40:");
    data.extend_from_slice(&[0u8; 40]);
    data.extend_from_slice(b"ee");
    let torrent = write_raw(dir, "bad.torrent", &data);

    let out = torsum(dir, [torrent.as_os_str(), "--no-progress".as_ref()]);
    assert_eq!(out.code, 1);
    assert!(out.stderr.contains("hashes"));
}

#[test]
fn v2_only_torrent_is_rejected_clearly() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let torrent = write_raw(
        dir,
        "v2.torrent",
        b"d4:infod4:name1:x9:file treele12:meta versioni2eee",
    );
    let out = torsum(dir, [torrent.as_os_str(), "--no-progress".as_ref()]);
    assert_eq!(out.code, 1);
    assert!(out.stderr.contains("v2-only"));
}

#[test]
fn negative_length_is_rejected() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let torrent = write_raw(
        dir,
        "neg.torrent",
        b"d4:infod4:name1:x6:lengthi-5e12:piece lengthi4e6:pieces0:ee",
    );
    let out = torsum(dir, [torrent.as_os_str(), "--no-progress".as_ref()]);
    assert_eq!(out.code, 1);
    assert!(out.stderr.contains("negative"));
}

#[test]
fn both_length_and_files_is_rejected() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let torrent = write_raw(
        dir,
        "both.torrent",
        b"d4:infod4:name1:x6:lengthi1e5:filesld6:lengthi1e4:pathl1:fee12:piece lengthi4e6:pieces20:aaaaaaaaaaaaaaaaaaaaee",
    );
    let out = torsum(dir, [torrent.as_os_str(), "--no-progress".as_ref()]);
    assert_eq!(out.code, 1);
}

#[test]
fn path_traversal_components_are_rejected() {
    let tmp = tmpdir();
    let dir = tmp.path();
    for (label, component) in [
        ("dotdot", ".."),
        ("slash", "a/b"),
        ("backslash", "a\\b"),
        ("abs", "/abs"),
    ] {
        let path_list = format!("4:pathl{}:{}e", component.len(), component);
        let data = format!(
            "d4:infod4:name1:x5:filesld6:lengthi1e{path_list}ee12:piece lengthi4e6:pieces20:aaaaaaaaaaaaaaaaaaaaee"
        );
        let torrent = write_raw(dir, &format!("{label}.torrent"), data.as_bytes());
        let out = torsum(dir, [torrent.as_os_str(), "--no-progress".as_ref()]);
        assert_eq!(
            out.code, 1,
            "{label}: stdout={} stderr={}",
            out.stdout, out.stderr
        );
        assert!(out.stderr.contains("unsafe"), "{label}: {}", out.stderr);
    }
}

#[test]
fn windows_device_and_colon_names_are_rejected() {
    let tmp = tmpdir();
    let dir = tmp.path();
    for component in ["CON", "lpt2", "file:ads"] {
        let data = format!(
            "d4:infod4:name1:x5:filesld6:lengthi1e4:pathl{}:{}eee12:piece lengthi4e6:pieces20:aaaaaaaaaaaaaaaaaaaaee",
            component.len(),
            component
        );
        let torrent = write_raw(dir, "dev.torrent", data.as_bytes());
        let out = torsum(dir, [torrent.as_os_str(), "--no-progress".as_ref()]);
        assert_eq!(out.code, 1, "{component}");
        assert!(out.stderr.contains("unsafe"), "{component}: {}", out.stderr);
    }
}

#[test]
fn invalid_utf8_name_is_rejected() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let mut data = Vec::new();
    data.extend_from_slice(b"d4:infod4:name1:\xff6:lengthi0e12:piece lengthi4e6:pieces0:ee");
    let torrent = write_raw(dir, "utf8.torrent", &data);
    let out = torsum(dir, [torrent.as_os_str(), "--no-progress".as_ref()]);
    assert_eq!(out.code, 1);
    assert!(out.stderr.contains("UTF-8"));
}

#[cfg(unix)]
#[test]
fn symlink_escape_through_missing_path_is_rejected() {
    let tmp = tmpdir();
    let dir = tmp.path();
    // root is the declared download dir; link inside points outside.
    let outside = tmpdir();
    let entries = [MultiEntry::missing(&["link", "evil.bin"], vec![1u8; 100])];
    multi_file(dir, "root", &entries, 4096);
    let root = dir.join("root");
    fs::create_dir(&root).unwrap();
    std::os::unix::fs::symlink(outside.path(), root.join("link")).unwrap();

    let out = torsum(dir, ["test.torrent", "--no-progress"]);
    assert_eq!(out.code, 1);
    assert!(out.stderr.contains("escapes"));
}

#[cfg(unix)]
#[test]
fn symlinked_root_resolves_inside_boundary() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let real = dir.join("real_root");
    let entries = [MultiEntry::file(&["a.bin"], vec![1u8; 100])];
    let (_, root) = multi_file(dir, "root", &entries, 4096);
    fs::rename(&root, &real).unwrap();
    std::os::unix::fs::symlink(&real, &root).unwrap();

    let out = torsum(dir, ["test.torrent", "--no-progress"]);
    assert!(out.ok(), "stdout={} stderr={}", out.stdout, out.stderr);
}

#[test]
fn invalid_incomplete_prefix_is_rejected() {
    let tmp = tmpdir();
    let dir = tmp.path();
    single_file(dir, "test.bin", b"data", 4096);
    for prefix in ["", "a/b", "a\\b"] {
        let out = torsum(
            dir,
            [
                "test.torrent",
                "--no-progress",
                "--incomplete-prefix",
                prefix,
            ],
        );
        assert_eq!(out.code, 1, "prefix {prefix:?}");
        assert!(
            out.stderr.contains("Invalid incomplete-file prefix"),
            "{}",
            out.stderr
        );
    }
}

#[test]
fn oversized_file_is_marked_despite_matching_hash() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let content = vec![0x42u8; 4096];
    let (_, payload) = single_file(dir, "test.bin", &content, 4096);
    let mut bigger = content.clone();
    bigger.extend_from_slice(&[0u8; 512]);
    fs::write(&payload, &bigger).unwrap();

    let out = torsum(dir, ["test.torrent", "--no-progress", "--mark-incomplete"]);
    assert_eq!(out.code, 1);
    assert!(dir.join("incomplete.test.bin").exists());
}

fn flip_byte(path: &Path, offset: usize) {
    let mut data = std::fs::read(path).unwrap();
    data[offset] ^= 0xFF;
    fs::write(path, &data).unwrap();
}

#[cfg(unix)]
#[test]
fn failed_rename_is_reported_and_fails() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tmpdir();
    let dir = tmp.path();
    let sub = dir.join("sub");
    fs::create_dir(&sub).unwrap();
    let payload = {
        // Single-file payload inside a dedicated directory so its
        // permissions can be locked down without touching the manifest.
        let content = b"data".repeat(10000);
        let p = sub.join("test.bin");
        fs::write(&p, &content).unwrap();
        let mut pieces = Vec::new();
        for chunk in content.chunks(PIECE) {
            pieces.extend_from_slice(&sha1(chunk));
        }
        let info = BVal::D(vec![
            (b"name".to_vec(), BVal::s("test.bin")),
            (b"piece length".to_vec(), BVal::I(PIECE as i64)),
            (b"pieces".to_vec(), BVal::S(pieces)),
            (b"length".to_vec(), BVal::I(content.len() as i64)),
        ]);
        fs::write(
            dir.join("t.torrent"),
            encode(&BVal::D(vec![(b"info".to_vec(), info)])),
        )
        .unwrap();
        p
    };
    flip_byte(&payload, 0);
    // Make the containing directory read-only so rename fails for non-root.
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o555)).unwrap();

    let out = torsum(
        sub.as_path(),
        [
            "../t.torrent",
            "test.bin",
            "--no-progress",
            "--mark-incomplete",
        ],
    );
    fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(out.code, 1);
    // Either the rename was refused (non-root) or, as root, it succeeded.
    assert!(
        out.stdout.contains("Failed to rename") || out.stdout.contains("Renamed incomplete file"),
        "stdout={}",
        out.stdout
    );
}
