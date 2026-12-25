//! Behavioral tests for mutations: marking, restoring, zero-piece repair
//! and orphan handling.

mod common;

use std::fs;
use std::path::Path;

use common::*;

fn corrupt(path: &Path, offset: usize) {
    let mut data = read(path);
    data[offset] ^= 0xFF;
    fs::write(path, &data).unwrap();
}

#[test]
fn mark_incomplete_renames_with_default_prefix() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let (_, payload) = single_file(dir, "test.bin", &b"data".repeat(10000), PIECE);
    corrupt(&payload, 0);

    let out = torsum(dir, ["test.torrent", "--no-progress", "--mark-incomplete"]);
    assert_eq!(out.code, 1);
    assert!(!payload.exists());
    assert!(dir.join("incomplete.test.bin").exists());
    assert!(out.stdout.contains("Renamed incomplete file to:"));
}

#[test]
fn mark_incomplete_custom_prefix() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let (_, payload) = single_file(dir, "test.bin", &b"data".repeat(10000), PIECE);
    corrupt(&payload, 0);

    let out = torsum(
        dir,
        ["test.torrent", "--no-progress", "--mark-incomplete", "BAD."],
    );
    assert_eq!(out.code, 1);
    assert!(dir.join("BAD.test.bin").exists());
}

#[test]
fn mark_incomplete_collision_gets_numbered_suffix() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let (_, payload) = single_file(dir, "test.bin", &b"data".repeat(10000), PIECE);
    fs::write(dir.join("incomplete.test.bin"), b"occupied").unwrap();
    corrupt(&payload, 0);

    let out = torsum(dir, ["test.torrent", "--no-progress", "--mark-incomplete"]);
    assert_eq!(out.code, 1);
    assert!(dir.join("incomplete.test.bin.1").exists());
    // The pre-existing file was never replaced.
    assert_eq!(read(&dir.join("incomplete.test.bin")), b"occupied");
}

#[test]
fn already_marked_file_is_not_double_prefixed() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let (_, payload) = single_file(dir, "test.bin", &b"data".repeat(10000), PIECE);
    let marked = dir.join("incomplete.test.bin");
    fs::rename(&payload, &marked).unwrap();
    corrupt(&marked, 5);

    let out = torsum(dir, ["test.torrent", "--no-progress", "--mark-incomplete"]);
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("already marked incomplete"));
    assert!(!dir.join("incomplete.incomplete.test.bin").exists());
}

#[test]
fn size_mismatch_marks_file_incomplete() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let (_, payload) = single_file(dir, "test.bin", &b"data".repeat(10000), PIECE);
    fs::write(&payload, b"short").unwrap();

    let out = torsum(dir, ["test.torrent", "--no-progress", "--mark-incomplete"]);
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("incorrect sizes"));
    assert!(dir.join("incomplete.test.bin").exists());
}

#[test]
fn dry_run_never_touches_files() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let (_, payload) = single_file(dir, "test.bin", &b"data".repeat(10000), PIECE);
    let original = read(&payload);
    corrupt(&payload, 0);
    let corrupted = read(&payload);

    let out = torsum(
        dir,
        [
            "test.torrent",
            "--no-progress",
            "--dry-run",
            "--mark-incomplete",
            "--overwrite-empty-pieces",
        ],
    );
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("[DRY RUN] Would rename:"));
    assert_eq!(read(&payload), corrupted, "payload must be untouched");
    assert!(!dir.join("incomplete.test.bin").exists());
    drop(original);
}

#[test]
fn substituted_incomplete_file_verifies_and_restores() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let (_, payload) = single_file(dir, "test.bin", &b"data".repeat(10000), PIECE);
    fs::rename(&payload, dir.join("incomplete.test.bin")).unwrap();

    let out = torsum(
        dir,
        ["test.torrent", "--no-progress", "--restore-incomplete"],
    );
    assert!(out.ok(), "stdout={} stderr={}", out.stdout, out.stderr);
    assert!(out.stdout.contains("Restored incomplete file:"));
    assert!(payload.exists());
    assert!(!dir.join("incomplete.test.bin").exists());
}

#[test]
fn restore_only_after_global_success() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let entries = [
        MultiEntry::file(&["good.bin"], vec![1u8; 4096]),
        MultiEntry::file(&["bad.bin"], vec![2u8; 4096]),
    ];
    let (_, root) = multi_file(dir, "root", &entries, 4096);
    // good.bin moves to incomplete.good.bin and stays valid; bad.bin is corrupt.
    fs::rename(root.join("good.bin"), root.join("incomplete.good.bin")).unwrap();
    corrupt(&root.join("bad.bin"), 0);

    let out = torsum(
        dir,
        ["test.torrent", "--no-progress", "--restore-incomplete"],
    );
    assert_eq!(out.code, 1);
    // Overall failure: the substitute stays put.
    assert!(root.join("incomplete.good.bin").exists());
    assert!(!root.join("good.bin").exists());
}

#[test]
fn legitimate_incomplete_prefixed_torrent_name_survives() {
    let tmp = tmpdir();
    let dir = tmp.path();
    // The torrent itself declares a file literally named "incomplete.x.bin".
    let (_, _payload) = single_file(dir, "incomplete.x.bin", &b"zz".repeat(2000), PIECE);

    let out = torsum(
        dir,
        ["test.torrent", "--no-progress", "--restore-incomplete"],
    );
    assert!(out.ok(), "stdout={} stderr={}", out.stdout, out.stderr);
    // It was never a substitution, so nothing was renamed.
    assert!(dir.join("incomplete.x.bin").exists());
    assert!(!dir.join("x.bin").exists());
}

#[test]
fn custom_incomplete_prefix_resolves_and_restores() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let (_, payload) = single_file(dir, "test.bin", &b"data".repeat(10000), PIECE);
    fs::rename(&payload, dir.join("part.test.bin")).unwrap();

    let out = torsum(
        dir,
        [
            "test.torrent",
            "--no-progress",
            "--incomplete-prefix",
            "part.",
            "--restore-incomplete",
        ],
    );
    assert!(out.ok(), "stdout={} stderr={}", out.stdout, out.stderr);
    assert!(payload.exists());
}

#[test]
fn default_prefix_is_fallback_after_custom() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let (_, payload) = single_file(dir, "test.bin", &b"data".repeat(10000), PIECE);
    fs::rename(&payload, dir.join("incomplete.test.bin")).unwrap();

    // Custom prefix configured, but the incomplete.* file is still found.
    let out = torsum(
        dir,
        [
            "test.torrent",
            "--no-progress",
            "--incomplete-prefix",
            "part.",
            "--restore-incomplete",
        ],
    );
    assert!(out.ok(), "stdout={} stderr={}", out.stdout, out.stderr);
    assert!(payload.exists());
}

#[test]
fn zero_piece_repair_fixes_junk() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let content = vec![0u8; 2 * 4096];
    let (_, payload) = single_file(dir, "test.bin", &content, 4096);
    // Write junk into the middle of piece 1.
    let mut data = content.clone();
    for b in &mut data[4200..4300] {
        *b = 0xAA;
    }
    fs::write(&payload, &data).unwrap();

    let out = torsum(
        dir,
        ["test.torrent", "--no-progress", "--overwrite-empty-pieces"],
    );
    assert!(out.ok(), "stdout={} stderr={}", out.stdout, out.stderr);
    assert!(out.stdout.contains("successfully overwritten and verified"));
    assert_eq!(read(&payload), content);
}

#[test]
fn zero_repair_spanning_multiple_files() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let entries = [
        MultiEntry::file(&["a.bin"], vec![0u8; 3000]),
        MultiEntry::file(&["b.bin"], vec![0u8; 3000]),
    ];
    let (_, root) = multi_file(dir, "root", &entries, 4096);
    // Piece 0 covers a[0..3000] + b[0..1096]; junk in both halves.
    let mut ad = read(&root.join("a.bin"));
    ad[10] = 0x77;
    fs::write(root.join("a.bin"), &ad).unwrap();
    let mut bd = read(&root.join("b.bin"));
    bd[5] = 0x88;
    fs::write(root.join("b.bin"), &bd).unwrap();

    let out = torsum(
        dir,
        ["test.torrent", "--no-progress", "--overwrite-empty-pieces"],
    );
    assert!(out.ok(), "stdout={} stderr={}", out.stdout, out.stderr);
    assert_eq!(read(&root.join("a.bin")), vec![0u8; 3000]);
    assert_eq!(read(&root.join("b.bin")), vec![0u8; 3000]);
}

#[test]
fn zero_repair_never_touches_padding() {
    let tmp = tmpdir();
    let dir = tmp.path();
    // Piece 0 = pad zeros (declared) + real zeros.
    let entries = [
        MultiEntry::padding(&["pad.bin"], 2048),
        MultiEntry::file(&["a.bin"], vec![0u8; 2048]),
    ];
    let (_, root) = multi_file(dir, "root", &entries, 4096);
    // Corrupt the real file only.
    let mut ad = read(&root.join("a.bin"));
    ad[0] = 0x55;
    fs::write(root.join("a.bin"), &ad).unwrap();

    let out = torsum(
        dir,
        ["test.torrent", "--no-progress", "--overwrite-empty-pieces"],
    );
    assert!(out.ok(), "stdout={} stderr={}", out.stdout, out.stderr);
    // The padding file was never created on disk.
    assert!(!root.join("pad.bin").exists());
    assert_eq!(read(&root.join("a.bin")), vec![0u8; 2048]);
}

#[test]
fn zero_repair_dry_run_reports_but_changes_nothing() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let content = vec![0u8; 4096];
    let (_, payload) = single_file(dir, "test.bin", &content, 4096);
    let mut data = content.clone();
    data[1] = 0x11;
    fs::write(&payload, &data).unwrap();

    let out = torsum(
        dir,
        [
            "test.torrent",
            "--no-progress",
            "--overwrite-empty-pieces",
            "--dry-run",
        ],
    );
    assert_eq!(out.code, 1);
    assert!(
        out.stdout
            .contains("Would overwrite 4096 bytes at offset 0")
    );
    assert_eq!(read(&payload), data);
}

#[test]
fn orphan_listing_and_deletion() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let entries = [MultiEntry::file(&["a.bin"], vec![1u8; 100])];
    let (_, root) = multi_file(dir, "root", &entries, 4096);
    fs::write(root.join("stray.txt"), b"stray").unwrap();
    fs::create_dir(root.join("sub")).unwrap();
    fs::write(root.join("sub").join("deep.log"), b"deep").unwrap();

    let list = torsum(dir, ["test.torrent", "--no-progress", "--list-orphans"]);
    assert!(list.ok(), "stdout={}", list.stdout);
    assert!(list.stdout.contains("Orphaned files detected"));
    assert!(list.stdout.contains("stray.txt"));
    assert!(list.stdout.contains("deep.log"));
    assert!(!list.stdout.contains("a.bin "));
    // Still present after listing.
    assert!(root.join("stray.txt").exists());

    let del = torsum(dir, ["test.torrent", "--no-progress", "--delete-orphans"]);
    assert!(del.ok(), "stdout={}", del.stdout);
    assert!(del.stdout.contains("Removed 2 orphaned files."));
    assert!(!root.join("stray.txt").exists());
    assert!(!root.join("sub").join("deep.log").exists());
    assert!(root.join("a.bin").exists());
}

#[test]
fn orphan_delete_dry_run_keeps_files() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let entries = [MultiEntry::file(&["a.bin"], vec![1u8; 100])];
    let (_, root) = multi_file(dir, "root", &entries, 4096);
    fs::write(root.join("stray.txt"), b"stray").unwrap();

    let out = torsum(
        dir,
        [
            "test.torrent",
            "--no-progress",
            "--delete-orphans",
            "--dry-run",
        ],
    );
    assert!(out.ok(), "stdout={}", out.stdout);
    assert!(out.stdout.contains("[DRY RUN] Would delete orphaned file:"));
    assert!(root.join("stray.txt").exists());
}

#[test]
fn orphan_mode_ignores_missing_payload() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let entries = [
        MultiEntry::file(&["a.bin"], vec![1u8; 100]),
        MultiEntry::missing(&["gone.bin"], vec![2u8; 100]),
    ];
    multi_file(dir, "root", &entries, 4096);

    let out = torsum(dir, ["test.torrent", "--no-progress", "--list-orphans"]);
    assert!(out.ok(), "stdout={} stderr={}", out.stdout, out.stderr);
    assert!(out.stdout.contains("No orphaned files detected"));
}

#[test]
fn orphan_mode_rejects_single_file_torrent() {
    let tmp = tmpdir();
    let dir = tmp.path();
    single_file(dir, "test.bin", b"data", 4096);

    let out = torsum(dir, ["test.torrent", "--no-progress", "--list-orphans"]);
    assert_eq!(out.code, 1);
    assert!(
        out.stdout
            .contains("Orphan detection is only available for multi-file torrents")
    );
}

#[test]
fn orphan_mode_warns_when_root_missing() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let entries = [MultiEntry::missing(&["a.bin"], vec![1u8; 100])];
    let (_, root) = multi_file(dir, "root", &entries, 4096);
    fs::remove_dir_all(&root).unwrap_or_default();

    let out = torsum(
        dir,
        [
            "test.torrent",
            "absent_root",
            "--no-progress",
            "--list-orphans",
        ],
    );
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("does not exist"));
}

#[test]
fn incomplete_variants_are_never_orphans() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let entries = [MultiEntry::file(&["a.bin"], vec![1u8; 100])];
    let (_, root) = multi_file(dir, "root", &entries, 4096);
    fs::write(root.join("incomplete.a.bin"), b"partial").unwrap();
    fs::write(root.join("incomplete.a.bin.1"), b"older mark").unwrap();
    fs::write(root.join("incomplete.stray.bin"), b"not declared").unwrap();

    let out = torsum(dir, ["test.torrent", "--no-progress", "--list-orphans"]);
    assert!(out.ok(), "stdout={}", out.stdout);
    // Declared variants (incl. numbered mark collisions) are protected.
    assert!(!out.stdout.contains("incomplete.a.bin\n"));
    assert!(!out.stdout.contains("incomplete.a.bin.1"));
    // A prefix-looking name for no declared file is ambiguous, not deleted.
    assert!(out.stdout.contains("incomplete.stray.bin"));
    assert!(out.stdout.contains("Ambiguous"));
}
