//! Behavioral parity tests for verification flows.

mod common;

use std::fs;

use common::*;

#[test]
fn real_sample_verifies() {
    let tmp = tmpdir();
    let dir = tmp.path();
    fs::copy(
        "tests/data/real_sample.torrent",
        dir.join("real_sample.torrent"),
    )
    .unwrap();
    fs::copy("tests/data/real_sample.bin", dir.join("real_sample.bin")).unwrap();

    let out = torsum(dir, ["real_sample.torrent", "--no-progress"]);
    assert!(out.ok(), "stdout={} stderr={}", out.stdout, out.stderr);
    assert!(out.stdout.contains("Verification successful"));
}

#[test]
fn real_sample_verifies_from_other_cwd() {
    let tmp = tmpdir();
    let dir = tmp.path();
    fs::copy(
        "tests/data/real_sample.torrent",
        dir.join("real_sample.torrent"),
    )
    .unwrap();
    fs::copy("tests/data/real_sample.bin", dir.join("real_sample.bin")).unwrap();

    let other = tmpdir();
    let torrent = dir.join("real_sample.torrent");
    let out = torsum(
        other.path(),
        [torrent.as_os_str(), "--no-progress".as_ref()],
    );
    assert!(out.ok(), "stdout={} stderr={}", out.stdout, out.stderr);
}

#[test]
fn single_file_directory_override() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let content = b"data".repeat(10000);
    let (_, payload) = single_file(dir, "test.bin", &content, PIECE);

    // Move payload into a separate directory and pass it as PATH.
    let alt = dir.join("alt");
    fs::create_dir(&alt).unwrap();
    fs::rename(&payload, alt.join("test.bin")).unwrap();

    let out = torsum(dir, ["test.torrent", "alt", "--no-progress"]);
    assert!(out.ok(), "stdout={} stderr={}", out.stdout, out.stderr);
}

#[test]
fn single_file_exact_file_override() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let content = b"data".repeat(10000);
    let (_, payload) = single_file(dir, "test.bin", &content, PIECE);
    let renamed = dir.join("renamed.bin");
    fs::rename(&payload, &renamed).unwrap();

    let out = torsum(dir, ["test.torrent", "renamed.bin", "--no-progress"]);
    assert!(out.ok(), "stdout={} stderr={}", out.stdout, out.stderr);
}

#[test]
fn single_file_missing_override_used_exactly() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let content = b"data".repeat(100);
    let (_, payload) = single_file(dir, "test.bin", &content, PIECE);
    fs::remove_file(&payload).unwrap();

    // Missing override path is used exactly, not reinterpreted.
    let out = torsum(dir, ["test.torrent", "nonexistent.bin", "--no-progress"]);
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("nonexistent.bin"));
    assert!(out.stderr.contains("Verification failed"));
}

#[test]
fn multi_file_root_override() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let entries = [
        MultiEntry::file(&["a.bin"], b"aaa".repeat(3000)),
        MultiEntry::file(&["b.bin"], b"bbb".repeat(3000)),
    ];
    let (_, root) = multi_file(dir, "root", &entries, PIECE);
    let moved = dir.join("moved_root");
    fs::rename(&root, &moved).unwrap();

    let out = torsum(dir, ["test.torrent", "moved_root", "--no-progress"]);
    assert!(out.ok(), "stdout={} stderr={}", out.stdout, out.stderr);
}

#[test]
fn corrupted_file_reports_piece_and_hash() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let content = b"data".repeat(10000);
    let (_, payload) = single_file(dir, "test.bin", &content, PIECE);
    let mut data = content.clone();
    data[0] ^= 0xFF;
    fs::write(&payload, &data).unwrap();

    let out = torsum(dir, ["test.torrent", "--no-progress"]);
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("Error: Hash mismatch at piece 0"));
    assert!(out.stdout.contains("Potentially corrupted file: test.bin"));
    assert!(out.stdout.contains("Expected hash:"));
    assert!(out.stdout.contains("Actual hash:"));
    assert!(out.stderr.contains("Verification failed"));
}

#[test]
fn missing_file_aborts_without_continue() {
    let tmp = tmpdir();
    let dir = tmp.path();
    single_file_torrent_only(dir, "test.bin", 3 * PIECE, PIECE);

    let out = torsum(dir, ["test.torrent", "--no-progress"]);
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("The following files are missing"));
    assert!(out.stdout.contains("test.bin"));
    // No hashing output follows.
    assert!(!out.stdout.contains("Hash mismatch"));
}

#[test]
fn missing_file_continues_and_skips_pieces() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let entries = [
        // Piece boundary at 4096: file_a covers piece 0, file_b piece 1.
        MultiEntry::file(&["a.bin"], vec![7u8; 4096]),
        MultiEntry::missing(&["b.bin"], vec![9u8; 4096]),
    ];
    multi_file(dir, "root", &entries, 4096);

    let out = torsum(
        dir,
        ["test.torrent", "--no-progress", "--continue-on-error"],
    );
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("The following files are missing"));
    assert!(out.stdout.contains("Continuing despite missing files"));
    // Only piece 0 verified; piece 1 skipped silently - no mismatch report.
    assert!(!out.stdout.contains("Hash mismatch"));
}

#[test]
fn truncated_file_supplies_zeros() {
    let tmp = tmpdir();
    let dir = tmp.path();
    // Expected: 4096 bytes of 0xAB in a.bin. Actual: first half present.
    let content = vec![0xABu8; 4096];
    let (_, payload) = single_file(dir, "test.bin", &content, 4096);
    let mut truncated = content.clone();
    truncated.truncate(2000);
    fs::write(&payload, &truncated).unwrap();

    let out = torsum(
        dir,
        ["test.torrent", "--no-progress", "--continue-on-error"],
    );
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("incorrect sizes"));
    assert!(out.stdout.contains("Hash mismatch at piece 0"));
}

#[test]
fn oversized_file_fails_size_check_even_with_matching_hash() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let content = vec![0xCDu8; 4096];
    let (_, payload) = single_file(dir, "test.bin", &content, 4096);
    let mut bigger = content.clone();
    bigger.extend_from_slice(&[0xEE; 100]);
    fs::write(&payload, &bigger).unwrap();

    let out = torsum(dir, ["test.torrent", "--no-progress"]);
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("incorrect sizes"));
    // Piece data matches, so no hash mismatch.
    assert!(!out.stdout.contains("Hash mismatch"));
}

#[test]
fn cross_file_piece_blames_all_files() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let entries = [
        MultiEntry::file(&["a.bin"], vec![1u8; 4096]),
        MultiEntry::file(&["b.bin"], vec![2u8; 4096]),
    ];
    let (_, root) = multi_file(dir, "root", &entries, 8192);
    // Corrupt end of a.bin and start of b.bin - both inside piece 0.
    let a = root.join("a.bin");
    let mut ad = read(&a);
    ad[4095] ^= 0xFF;
    fs::write(&a, &ad).unwrap();
    let b = root.join("b.bin");
    let mut bd = read(&b);
    bd[0] ^= 0xFF;
    fs::write(&b, &bd).unwrap();

    let out = torsum(dir, ["test.torrent", "--no-progress"]);
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("spans multiple files"));
    assert!(out.stdout.contains("a.bin"));
    assert!(out.stdout.contains("b.bin"));
}

#[test]
fn continue_on_error_reports_file_once() {
    let tmp = tmpdir();
    let dir = tmp.path();
    // 3 pieces, all from the same file, all corrupted.
    let content = vec![0x55u8; 3 * 4096];
    let (_, payload) = single_file(dir, "test.bin", &content, 4096);
    fs::write(&payload, vec![0x99u8; 3 * 4096]).unwrap();

    let out = torsum(
        dir,
        ["test.torrent", "--no-progress", "--continue-on-error"],
    );
    assert_eq!(out.code, 1);
    let count = out.stdout.matches("Potentially corrupted file").count();
    assert_eq!(count, 1, "stdout={}", out.stdout);
    // All three pieces reported as mismatched via piece index lines.
    assert_eq!(out.stdout.matches("Hash mismatch at piece").count(), 1);
}

#[test]
fn empty_payload_torrent_verifies() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let (_, _payload) = single_file(dir, "empty.bin", &[], 4096);

    let out = torsum(dir, ["test.torrent", "--no-progress"]);
    assert!(out.ok(), "stdout={} stderr={}", out.stdout, out.stderr);
    assert!(out.stdout.contains("Verification successful"));
}

#[test]
fn missing_zero_length_file_is_reported() {
    let tmp = tmpdir();
    let dir = tmp.path();
    single_file_torrent_only(dir, "empty.bin", 0, 4096);

    let out = torsum(dir, ["test.torrent", "--no-progress"]);
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("The following files are missing"));
}

#[test]
fn partial_final_piece_verifies() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let content = vec![0x33u8; 2 * 4096 + 111];
    single_file(dir, "test.bin", &content, 4096);

    let out = torsum(dir, ["test.torrent", "--no-progress"]);
    assert!(out.ok(), "stdout={} stderr={}", out.stdout, out.stderr);
}

#[test]
fn padding_entries_are_never_read() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let entries = [
        MultiEntry::file(&["a.bin"], vec![1u8; 3000]),
        MultiEntry::padding(&["_____padding_file_0"], 4096),
        MultiEntry::file(&["b.bin"], vec![2u8; 3000]),
    ];
    multi_file(dir, "root", &entries, 4096);

    let out = torsum(dir, ["test.torrent", "--no-progress"]);
    assert!(out.ok(), "stdout={} stderr={}", out.stdout, out.stderr);
}

#[test]
fn directory_as_payload_is_not_a_regular_file() {
    let tmp = tmpdir();
    let dir = tmp.path();
    single_file_torrent_only(dir, "test.bin", 4096, 4096);
    fs::create_dir(dir.join("test.bin")).unwrap();

    let out = torsum(dir, ["test.torrent", "--no-progress"]);
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("not regular files"));
}

#[test]
fn usage_error_exits_2_and_help_exits_0() {
    let tmp = tmpdir();
    let help = torsum(tmp.path(), ["--help"]);
    assert_eq!(help.code, 0);

    let usage = torsum(tmp.path(), ["--definitely-not-a-flag"]);
    assert_eq!(usage.code, 2);
}

#[test]
fn mark_incomplete_never_swallows_positional_path() {
    // A positional PATH after bare `--mark-incomplete` must keep its
    // meaning: only `--mark-incomplete=PREFIX` may carry the value.
    let tmp = tmpdir();
    let (torrent, payload) = single_file(tmp.path(), "a.bin", b"data", PIECE);
    let other = tmp.path().join("somedir");
    std::fs::create_dir(&other).unwrap();
    std::fs::copy(&payload, other.join("a.bin")).unwrap();

    // PATH after the bare flag is still the path: verification runs there.
    let out = torsum(
        tmp.path(),
        [
            torrent.to_str().unwrap(),
            "--no-progress",
            "--mark-incomplete",
            other.to_str().unwrap(),
        ],
    );
    assert_eq!(out.code, 0, "{}", out.stderr);
    // Prefix values only bind through the equals form.
    let eq = torsum(
        tmp.path(),
        [
            torrent.to_str().unwrap(),
            "--no-progress",
            "--mark-incomplete=BAD.",
        ],
    );
    assert_eq!(eq.code, 0, "{}", eq.stderr);
}

#[test]
fn missing_torrent_file_exits_1() {
    let tmp = tmpdir();
    let out = torsum(tmp.path(), ["no_such.torrent", "--no-progress"]);
    assert_eq!(out.code, 1);
    assert!(out.stderr.contains("not found"));
}

#[test]
fn multibyte_torrent_name_does_not_panic() {
    // The progress description truncates the torrent name to 30 characters;
    // byte-oriented slicing used to panic mid-codepoint for long UTF-8 names.
    let tmp = tmpdir();
    // 10 ascii bytes + 10x3-byte chars = 40 bytes: byte 30 sits mid-character.
    let name = format!("aaaaaaaaaa{}", "あ".repeat(10));
    let content = b"multibyte".to_vec();
    let (torrent, _payload) = single_file(tmp.path(), &name, &content, PIECE);
    // No --no-progress: the bar path is where the truncation happens.
    let out = torsum(tmp.path(), [torrent.to_str().unwrap()]);
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);
}

#[test]
fn many_files_verify_with_bounded_handle_cache() {
    // More payload files than the shared handle cache holds: verification
    // must reopen/evict instead of failing on descriptor exhaustion.
    let tmp = tmpdir();
    let entries: Vec<MultiEntry> = (0..150)
        .map(|i| MultiEntry::file(&["sub", &format!("file{i:03}.bin")], vec![b'x'; 100]))
        .collect();
    let (torrent, _root) = multi_file(tmp.path(), "data", &entries, PIECE);
    for mode in ["parallel", "mmap"] {
        let out = torsum(
            tmp.path(),
            [
                torrent.to_str().unwrap(),
                "--no-progress",
                "--io-mode",
                mode,
                "--jobs",
                "4",
            ],
        );
        assert_eq!(out.code, 0, "{mode} stderr: {}", out.stderr);
    }
}

#[test]
fn unicode_paths_in_multi_file_torrent_verify() {
    // Multi-file manifest with UTF-8 directory and file components: byte-vs-
    // character confusion in path handling must not break resolution.
    let tmp = tmpdir();
    let entries = vec![
        MultiEntry::file(&["daten", "übung-ß.bin"], vec![b'u'; 700]),
        MultiEntry::file(&["日本語", "ファイル.bin"], vec![b'j'; 300]),
        MultiEntry::file(&["daten", "plain.bin"], vec![b'p'; 200]),
    ];
    let (torrent, _root) = multi_file(tmp.path(), "datenwurzel-ö", &entries, PIECE);
    for mode in ["parallel", "buffered"] {
        let out = torsum(
            tmp.path(),
            [
                torrent.to_str().unwrap(),
                "--no-progress",
                "--io-mode",
                mode,
            ],
        );
        assert_eq!(out.code, 0, "mode={mode} stderr: {}", out.stderr);
        assert!(
            out.stdout.contains("Verification successful"),
            "mode={mode}"
        );
    }
}
