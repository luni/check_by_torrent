//! Run the core verification scenarios through every --io-mode and a couple
//! of --jobs settings. All engines must produce identical observable
//! behavior; only the read path differs.

mod common;

use common::*;

const MODES: &[&str] = &["buffered", "parallel", "mmap", "direct"];

/// Probe whether an I/O mode works on this filesystem (e.g. O_DIRECT may be
/// unsupported on tmpfs or non-Linux targets).
fn mode_supported(dir: &std::path::Path, mode: &str) -> bool {
    let (torrent, _) = single_file(dir, "probe.bin", b"probe-data", PIECE);
    let out = torsum(
        dir,
        [
            torrent.as_os_str(),
            "--no-progress".as_ref(),
            "--io-mode".as_ref(),
            mode.as_ref(),
        ],
    );
    if !out.ok() && out.stdout.contains("not supported") {
        return false;
    }
    out.ok()
}

fn supported_modes(dir: &std::path::Path) -> Vec<&'static str> {
    MODES
        .iter()
        .copied()
        .filter(|m| mode_supported(dir, m))
        .collect()
}

#[test]
fn all_modes_verify_clean_multifile() {
    let dir = tmpdir();
    for mode in supported_modes(dir.path()) {
        for jobs in ["1", "4"] {
            let entries = vec![
                MultiEntry::file(&["a.bin"], vec![1u8; PIECE + 100]),
                MultiEntry::file(&["sub", "b.bin"], vec![2u8; PIECE]),
                MultiEntry::padding(&[".pad", "8"], 8),
                MultiEntry::file(&["c.bin"], vec![3u8; 500]),
            ];
            let (torrent, _root) = multi_file(dir.path(), "data", &entries, PIECE);
            let out = torsum(
                dir.path(),
                [
                    torrent.as_os_str(),
                    "--no-progress".as_ref(),
                    "--io-mode".as_ref(),
                    mode.as_ref(),
                    "--jobs".as_ref(),
                    jobs.as_ref(),
                ],
            );
            assert!(
                out.ok(),
                "mode={mode} jobs={jobs}: {}",
                out.stdout + &out.stderr
            );
            assert!(out.stdout.contains("Verification successful"), "{mode}");
        }
    }
}

#[test]
fn all_modes_report_identical_mismatch() {
    let dir = tmpdir();
    let mut baseline: Option<String> = None;
    for mode in supported_modes(dir.path()) {
        let sub = dir.path().join(format!("case_{mode}"));
        std::fs::create_dir_all(&sub).unwrap();
        let content = vec![7u8; PIECE * 2];
        let (torrent, payload) = single_file(&sub, "f.bin", &content, PIECE);
        let mut corrupted = read(&payload);
        corrupted[10] ^= 0xff;
        std::fs::write(&payload, corrupted).unwrap();
        let out = torsum(
            &sub,
            [
                torrent.as_os_str(),
                "--no-progress".as_ref(),
                "--io-mode".as_ref(),
                mode.as_ref(),
            ],
        );
        assert_eq!(out.code, 1, "mode={mode}");
        assert!(
            out.stdout.contains("Hash mismatch at piece 0"),
            "{mode}: {}",
            out.stdout
        );
        assert!(out.stdout.contains("Potentially corrupted file"), "{mode}");
        let normalized = out.stdout.replace(sub.to_str().unwrap(), "DIR");
        if let Some(base) = &baseline {
            assert_eq!(&normalized, base, "mode {mode} output differs");
        } else {
            baseline = Some(normalized);
        }
    }
}

#[test]
fn all_modes_truncate_to_zeros() {
    let dir = tmpdir();
    for mode in supported_modes(dir.path()) {
        let sub = dir.path().join(format!("trunc_{mode}"));
        std::fs::create_dir_all(&sub).unwrap();
        let content = vec![9u8; PIECE + 512];
        let (torrent, payload) = single_file(&sub, "f.bin", &content, PIECE);
        // Truncate inside the second piece: tail bytes become zeros.
        std::fs::write(&payload, &content[..PIECE + 100]).unwrap();
        let out = torsum(
            &sub,
            [
                torrent.as_os_str(),
                "--no-progress".as_ref(),
                "--io-mode".as_ref(),
                mode.as_ref(),
                "--continue-on-error".as_ref(),
            ],
        );
        assert_eq!(out.code, 1, "mode={mode}: {}", out.stdout);
        assert!(
            out.stdout.contains("incorrect sizes"),
            "{mode}: {}",
            out.stdout
        );
        assert!(
            out.stdout.contains("Hash mismatch at piece 1"),
            "{mode}: {}",
            out.stdout
        );
    }
}

#[test]
fn all_modes_repair_zero_piece() {
    let dir = tmpdir();
    for mode in supported_modes(dir.path()) {
        let sub = dir.path().join(format!("repair_{mode}"));
        std::fs::create_dir_all(&sub).unwrap();
        // Piece 0 must be zeros; piece 1 real data.
        let mut content = vec![0u8; PIECE];
        content.extend_from_slice(&vec![5u8; PIECE]);
        let (torrent, payload) = single_file(&sub, "f.bin", &content, PIECE);
        // Fill piece 0 with junk so it needs the zero-piece repair.
        let mut junk = read(&payload);
        for b in junk.iter_mut().take(PIECE) {
            *b = 0xAB;
        }
        std::fs::write(&payload, junk).unwrap();
        let out = torsum(
            &sub,
            [
                torrent.as_os_str(),
                "--no-progress".as_ref(),
                "--io-mode".as_ref(),
                mode.as_ref(),
                "--jobs".as_ref(),
                "4".as_ref(),
                "--overwrite-empty-pieces".as_ref(),
            ],
        );
        assert!(out.ok(), "mode={mode}: {}{}", out.stdout, out.stderr);
        assert!(
            out.stdout.contains("successfully overwritten and verified"),
            "{mode}: {}",
            out.stdout
        );
        assert_eq!(read(&payload), content, "{mode}: payload not repaired");
    }
}

#[test]
fn all_modes_skip_missing_under_continue() {
    let dir = tmpdir();
    for mode in supported_modes(dir.path()) {
        let sub = dir.path().join(format!("miss_{mode}"));
        std::fs::create_dir_all(&sub).unwrap();
        let entries = vec![
            MultiEntry::file(&["here.bin"], vec![4u8; PIECE]),
            MultiEntry::missing(&["gone.bin"], vec![6u8; PIECE]),
        ];
        let (torrent, _root) = multi_file(&sub, "data", &entries, PIECE);
        let out = torsum(
            &sub,
            [
                torrent.as_os_str(),
                "--no-progress".as_ref(),
                "--io-mode".as_ref(),
                mode.as_ref(),
                "--continue-on-error".as_ref(),
            ],
        );
        assert_eq!(out.code, 1, "mode={mode}: {}", out.stdout);
        assert!(
            out.stdout.contains("files are missing"),
            "{mode}: {}",
            out.stdout
        );
    }
}
