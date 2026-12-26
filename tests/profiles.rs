//! `--io-profile` acceptance, validation and interaction with `--io-mode`.

mod common;

use common::{PIECE, single_file, tmpdir, torsum};

fn payload() -> Vec<u8> {
    vec![7u8; 100_000]
}

fn verify_with(args: &[&str]) -> common::Outcome {
    let dir = tmpdir();
    single_file(dir.path(), "file.bin", &payload(), PIECE);
    let mut full = vec!["test.torrent", "--no-progress"];
    full.extend_from_slice(args);
    torsum(dir.path(), &full)
}

#[test]
fn profile_hdd_verifies_clean() {
    let outcome = verify_with(&["--io-profile", "hdd"]);
    assert!(
        outcome.ok(),
        "hdd profile verify failed: code={} stdout={}",
        outcome.code,
        outcome.stdout
    );
}

#[test]
fn profile_ssd_verifies_clean() {
    let outcome = verify_with(&["--io-profile", "ssd"]);
    assert!(
        outcome.ok(),
        "ssd profile verify failed: code={} stdout={}",
        outcome.code,
        outcome.stdout
    );
}

#[test]
fn profile_balanced_and_auto_verify_clean() {
    for profile in ["balanced", "auto"] {
        let outcome = verify_with(&["--io-profile", profile]);
        assert!(
            outcome.ok(),
            "{profile} profile verify failed: code={} stdout={}",
            outcome.code,
            outcome.stdout
        );
    }
}

#[test]
fn profile_invalid_value_is_usage_error() {
    let outcome = verify_with(&["--io-profile", "nvme"]);
    assert_eq!(
        outcome.code, 2,
        "expected usage error, got code={} stdout={}",
        outcome.code, outcome.stdout
    );
}

#[test]
fn explicit_io_mode_wins_over_profile() {
    let outcome = verify_with(&["--io-profile", "hdd", "--io-mode", "mmap"]);
    assert!(
        outcome.ok(),
        "explicit mmap + profile failed: code={} stdout={}",
        outcome.code,
        outcome.stdout
    );
}

#[test]
fn profile_corruption_still_detected() {
    let dir = tmpdir();
    let content = payload();
    let (_, payload_path) = single_file(dir.path(), "file.bin", &content, PIECE);
    let mut corrupted = content.clone();
    corrupted[500] ^= 0xff;
    std::fs::write(&payload_path, &corrupted).unwrap();
    let outcome = torsum(
        dir.path(),
        ["test.torrent", "--no-progress", "--io-profile", "hdd"],
    );
    assert_eq!(
        outcome.code, 1,
        "corruption not detected: code={} stdout={}",
        outcome.code, outcome.stdout
    );
    assert!(outcome.stdout.contains("Hash mismatch"));
}

#[test]
fn profile_with_jobs_and_multi_file() {
    let dir = tmpdir();
    let entries = vec![
        common::MultiEntry::file(&["a.bin"], vec![1u8; 40_000]),
        common::MultiEntry::file(&["b.bin"], vec![2u8; 40_000]),
    ];
    common::multi_file(dir.path(), "data", &entries, PIECE);
    for profile in ["hdd", "ssd", "balanced", "auto"] {
        let outcome = torsum(
            dir.path(),
            [
                "test.torrent",
                "--no-progress",
                "--io-profile",
                profile,
                "--jobs",
                "4",
            ],
        );
        assert!(
            outcome.ok(),
            "{profile} multi-file verify failed: code={} stdout={}",
            outcome.code,
            outcome.stdout
        );
    }
}

#[test]
fn resolution_is_reported_on_stderr() {
    let outcome = verify_with(&["--io-profile", "hdd"]);
    assert!(
        outcome.stderr.contains("reader=buffered") && outcome.stderr.contains("profile=hdd"),
        "stderr={}",
        outcome.stderr
    );
    // the informational line must not leak into stdout: python parity lives there
    assert!(
        !outcome.stdout.contains("reader="),
        "stdout={}",
        outcome.stdout
    );

    let explicit = verify_with(&["--io-mode", "parallel"]);
    assert!(
        explicit.stderr.contains("reader=parallel") && explicit.stderr.contains("explicit"),
        "stderr={}",
        explicit.stderr
    );

    let auto = verify_with(&[]);
    assert!(
        auto.stderr.contains("profile=auto->"),
        "stderr={}",
        auto.stderr
    );
}
