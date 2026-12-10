"""Integration tests for torrent verification workflow."""

import hashlib
from collections.abc import Iterator
from pathlib import Path

import bencodepy
import pytest

from check_by_torrent import check_by_torrent as cbt
from check_by_torrent.check_by_torrent import VerificationOptions, verify_torrent


def test_verify_torrent_single_file(single_file_torrent: tuple[Path, Path]) -> None:
    """Test verify_torrent with a valid single file torrent."""
    torrent_path, file_path = single_file_torrent
    assert file_path.exists(), f"Test file {file_path} does not exist"
    assert verify_torrent(str(torrent_path), torrent_path.parent) is True


def test_verify_torrent_missing_file(single_file_torrent: tuple[Path, Path]) -> None:
    """Test verify_torrent with a missing file."""
    torrent_path, file_path = single_file_torrent
    file_path.unlink()  # Delete the file
    assert verify_torrent(str(torrent_path), file_path.parent) is False


def test_verify_torrent_missing_file_with_continue_on_error(single_file_torrent: tuple[Path, Path], capsys: pytest.CaptureFixture[str]) -> None:
    """Test verify_torrent with --continue-on-error should handle missing files gracefully."""
    torrent_path, file_path = single_file_torrent
    file_path.unlink()  # Delete the file

    # Should continue despite missing file and return False (due to missing files)
    result = verify_torrent(str(torrent_path), file_path.parent, VerificationOptions(continue_on_error=True))
    assert result is False

    combined = "".join(capsys.readouterr())
    # Should report the missing file
    assert "Error: The following files are missing:" in combined
    assert str(file_path) in combined
    # Should mention continuing despite missing files
    assert "Continuing despite missing files" in combined


def _build_overlapping_piece_fixture(tmp_path: Path) -> tuple[Path, Path, list[Path]]:
    """Create a torrent whose piece spans multiple files."""
    piece_length = 8
    download_dir = tmp_path / "overlap_payload"
    download_dir.mkdir()

    file_specs = [
        ("file0.bin", b"A" * 6),
        ("file1.bin", b"B" * 6),
    ]

    files_meta: list[dict[bytes, object]] = []
    file_paths: list[Path] = []
    combined = bytearray()
    for name, content in file_specs:
        path = download_dir / name
        path.write_bytes(content)
        file_paths.append(path)
        files_meta.append({b"path": [name.encode()], b"length": len(content)})
        combined.extend(content)

    pieces = bytearray()
    for offset in range(0, len(combined), piece_length):
        pieces.extend(hashlib.sha1(combined[offset : offset + piece_length]).digest())

    info = {
        b"name": b"overlap",
        b"piece length": piece_length,
        b"files": files_meta,
        b"pieces": bytes(pieces),
    }

    torrent_path = tmp_path / "overlap.torrent"
    torrent_path.write_bytes(bencodepy.encode({b"info": info}))
    return torrent_path, download_dir, file_paths


def test_verify_torrent_reports_all_files_for_overlapping_piece(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Pieces spanning multiple files should report every affected file."""
    torrent_path, download_dir, file_paths = _build_overlapping_piece_fixture(tmp_path)
    corrupted_file = file_paths[0]
    original = corrupted_file.read_bytes()
    corrupted_file.write_bytes(b"Z" + original[1:])

    assert verify_torrent(str(torrent_path), download_dir) is False
    captured = capsys.readouterr()
    combined = captured.out + captured.err
    assert "Piece spans multiple files" in combined
    assert str(file_paths[0]) in combined
    assert str(file_paths[1]) in combined


def test_verify_torrent_real_sample(real_sample_torrent: tuple[Path, Path]) -> None:
    """Test verify_torrent using a real torrent/payload pair checked into the repo."""
    torrent_path, payload_path = real_sample_torrent
    assert payload_path.exists(), "Real sample payload missing"
    assert verify_torrent(str(torrent_path), payload_path.parent) is True


def test_verify_torrent_corrupted_file(single_file_torrent: tuple[Path, Path]) -> None:
    """Test verify_torrent with a corrupted file."""
    torrent_path, file_path = single_file_torrent
    with open(file_path, "ab") as f:
        f.write(b"corruption")
    assert verify_torrent(str(torrent_path), file_path.parent) is False


def test_verify_torrent_missing_torrent_file(tmp_path: Path) -> None:
    """verify_torrent should gracefully fail when the torrent file is absent."""
    assert verify_torrent(str(tmp_path / "missing.torrent")) is False


def test_verify_torrent_ignores_bep47_padding_files(tmp_path: Path) -> None:
    """BEP47 padding file entries should be treated as implicit zero bytes."""

    piece_length = 8
    download_dir = tmp_path / "padding_payload"
    download_dir.mkdir()

    payload_dir = download_dir / "tea"
    payload_dir.mkdir()

    file0 = payload_dir / "file0.bin"
    file1 = payload_dir / "file1.bin"
    file0.write_bytes(b"A" * 6)
    file1.write_bytes(b"B" * 6)

    padding_name = "_____padding_file_0"
    padding_path = payload_dir / padding_name

    files_meta: list[dict[bytes, object]] = [
        {b"path": [b"tea", b"file0.bin"], b"length": 6},
        {b"path": [b"tea", padding_name.encode()], b"length": 4, b"attr": b"p"},
        {b"path": [b"tea", b"file1.bin"], b"length": 6},
    ]

    combined = file0.read_bytes() + (b"\x00" * 4) + file1.read_bytes()
    pieces = bytearray()
    for offset in range(0, len(combined), piece_length):
        pieces.extend(hashlib.sha1(combined[offset : offset + piece_length]).digest())

    info = {
        b"name": b"padding",
        b"piece length": piece_length,
        b"files": files_meta,
        b"pieces": bytes(pieces),
    }

    torrent_path = tmp_path / "padding.torrent"
    torrent_path.write_bytes(bencodepy.encode({b"info": info}))

    assert not padding_path.exists()
    assert verify_torrent(str(torrent_path), download_dir) is True


def test_verify_torrent_lists_orphans(multi_file_torrent: tuple[Path, Path], capsys: pytest.CaptureFixture[str]) -> None:
    """Listing orphans should report unexpected files and still verify successfully."""
    torrent_path, download_dir = multi_file_torrent
    orphan = download_dir / "orphan.bin"
    orphan.write_bytes(b"orphan")

    assert verify_torrent(str(torrent_path), download_dir, VerificationOptions(list_orphans=True)) is True
    combined = "".join(capsys.readouterr())
    assert "Orphaned files detected" in combined
    assert str(orphan) in combined


def test_verify_torrent_orphan_mode_ignores_missing_payload(multi_file_torrent: tuple[Path, Path], capsys: pytest.CaptureFixture[str]) -> None:
    """Orphan listing should not fail when expected files are missing."""
    torrent_path, download_dir = multi_file_torrent
    missing = download_dir / "file_0.bin"
    if missing.exists():
        missing.unlink()
    orphan = download_dir / "extra.bin"
    orphan.write_bytes(b"extra")

    assert verify_torrent(str(torrent_path), download_dir, VerificationOptions(list_orphans=True)) is True
    combined = "".join(capsys.readouterr())
    assert str(orphan) in combined
    assert "No orphaned files detected" not in combined


def test_verify_torrent_deletes_orphans(multi_file_torrent: tuple[Path, Path], capsys: pytest.CaptureFixture[str]) -> None:
    """Deletion flag should remove orphan files and report progress."""
    torrent_path, download_dir = multi_file_torrent
    orphan = download_dir / "delete_me.bin"
    orphan.write_bytes(b"remove me")

    assert verify_torrent(str(torrent_path), torrent_path.parent, VerificationOptions(list_orphans=True, delete_orphans=True)) is True
    combined = "".join(capsys.readouterr())
    assert "Deleting orphaned file" in combined
    assert "Removed" in combined and "orphaned file" in combined
    assert not orphan.exists()


def test_verify_torrent_marks_incomplete_files(
    single_file_torrent: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A custom prefix should be prepended to corrupted files."""
    torrent_path, file_path = single_file_torrent
    file_path.write_bytes(b"\x00" * file_path.stat().st_size)

    assert verify_torrent(str(torrent_path), file_path.parent, VerificationOptions(mark_incomplete_prefix="bad.")) is False
    combined = "".join(capsys.readouterr())
    assert "Renamed incomplete file" in combined
    assert file_path.with_name(f"bad.{file_path.name}").exists()


def test_verify_torrent_marks_incomplete_default_prefix(
    single_file_torrent: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Default incomplete. prefix should be used when none is specified."""
    torrent_path, file_path = single_file_torrent
    file_path.write_bytes(b"\x00" * file_path.stat().st_size)

    assert verify_torrent(str(torrent_path), file_path.parent, VerificationOptions(mark_incomplete_prefix="incomplete.")) is False
    combined = "".join(capsys.readouterr())
    assert "Renamed incomplete file" in combined
    assert file_path.with_name(f"incomplete.{file_path.name}").exists()


def test_verify_torrent_marks_incomplete_when_continue_on_error(
    single_file_torrent: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """When both options are active, reporting continues and corrupted files are still renamed."""
    torrent_path, file_path = single_file_torrent
    file_path.write_bytes(b"\x00" * file_path.stat().st_size)

    assert verify_torrent(str(torrent_path), file_path.parent, VerificationOptions(continue_on_error=True, mark_incomplete_prefix="badcontinue.")) is False
    combined = "".join(capsys.readouterr())
    assert "Renamed incomplete file" in combined
    assert not file_path.exists()
    assert file_path.with_name(f"badcontinue.{file_path.name}").exists()


def test_verify_torrent_treats_incomplete_as_present(
    single_file_torrent: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """incomplete.$file should be treated as present but mismatched."""
    torrent_path, file_path = single_file_torrent
    # Rename file to incomplete.$file
    incomplete_path = file_path.with_name(f"incomplete.{file_path.name}")
    file_path.rename(incomplete_path)

    # The verification should succeed because the incomplete file has the same content
    # as the original (we just renamed it), so hashes match
    assert verify_torrent(str(torrent_path), file_path.parent) is True
    combined = "".join(capsys.readouterr())
    assert "missing files" not in combined
    assert "Hash mismatch" not in combined


def test_verify_torrent_continue_on_error_reports_first_mismatch_per_file(
    single_file_torrent: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """continue_on_error should keep hashing and record first mismatch per file."""
    torrent_path, file_path = single_file_torrent
    file_path.write_bytes(b"\x00" * file_path.stat().st_size)

    min_expected_mismatches = 1  # Changed to 1 since we now only report first mismatch per file
    observed: list[int] = []
    original_report = cbt._report_hash_mismatch

    def recorder(report: cbt.HashMismatchReport) -> None:
        observed.append(report.piece_index)
        original_report(report)

    monkeypatch.setattr(cbt, "_report_hash_mismatch", recorder)
    result = verify_torrent(str(torrent_path), file_path.parent, VerificationOptions(continue_on_error=True))
    assert result is False
    assert len(observed) >= min_expected_mismatches


def test_verify_torrent_restores_incomplete_files(
    single_file_torrent: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """--restore-incomplete should rename incomplete.$file to $file when hashes match."""
    torrent_path, file_path = single_file_torrent

    # Remove original file and create incomplete file with correct content
    original_content = file_path.read_bytes()
    file_path.unlink()
    incomplete_file = file_path.with_name(f"incomplete.{file_path.name}")
    incomplete_file.write_bytes(original_content)

    # Verify with restore option
    assert verify_torrent(str(torrent_path), torrent_path.parent, VerificationOptions(restore_incomplete=True)) is True
    combined = "".join(capsys.readouterr())

    # Check that file was restored
    assert "Restored incomplete file" in combined
    assert "Successfully restored 1 incomplete file(s)" in combined
    assert file_path.exists()
    assert not incomplete_file.exists()
    assert file_path.read_bytes() == original_content


def test_verify_torrent_does_not_restore_when_hashes_mismatch(
    single_file_torrent: tuple[Path, Path],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """--restore-incomplete should not restore files when hashes don't match."""
    torrent_path, file_path = single_file_torrent

    # Remove original file and create incomplete file with wrong content
    file_path.unlink()
    incomplete_file = file_path.with_name(f"incomplete.{file_path.name}")
    incomplete_file.write_bytes(b"wrong content")

    # Verify with restore option
    assert verify_torrent(str(torrent_path), torrent_path.parent, VerificationOptions(restore_incomplete=True)) is False
    combined = "".join(capsys.readouterr())

    # Check that file was NOT restored
    assert "Restored incomplete file" not in combined
    assert not file_path.exists()
    assert incomplete_file.exists()


def test_verify_torrent_length_mismatch(monkeypatch: pytest.MonkeyPatch, single_file_torrent: tuple[Path, Path]) -> None:
    """If not all bytes are processed, verification should fail."""
    torrent_path, file_path = single_file_torrent
    original_generator = cbt.pieces_generator

    def limited_generator(info: cbt.TorrentInfo, alt_file: cbt.BytesOrStrPath | None = None) -> Iterator[bytes]:
        gen = original_generator(info, alt_file)
        try:
            yield next(gen)
        except StopIteration:
            return

    monkeypatch.setattr(cbt, "pieces_generator", limited_generator)
    assert verify_torrent(str(torrent_path), file_path.parent) is False


def test_verify_torrent_decode_error(monkeypatch: pytest.MonkeyPatch, single_file_torrent: tuple[Path, Path]) -> None:
    """Unexpected decode errors should be caught and reported as False."""
    torrent_path, _ = single_file_torrent

    def boom(*_args: object, **_kwargs: object) -> None:
        raise ValueError("boom")

    monkeypatch.setattr(cbt.bencodepy, "decode", boom)
    assert verify_torrent(str(torrent_path), torrent_path.parent) is False


def _write_single_file_test_torrent(tmp_path: Path, name: str, content: bytes, piece_length: int = 8) -> Path:
    pieces = bytearray()
    for offset in range(0, len(content), piece_length):
        pieces.extend(hashlib.sha1(content[offset : offset + piece_length]).digest())
    info = {
        b"name": name.encode(),
        b"piece length": piece_length,
        b"length": len(content),
        b"pieces": bytes(pieces),
    }
    torrent_path = tmp_path / f"{name}.torrent"
    torrent_path.write_bytes(bencodepy.encode({b"info": info}))
    return torrent_path


def _write_multi_file_test_torrent(tmp_path: Path, name: str, file_names: list[str], contents: list[bytes], piece_length: int = 8) -> Path:
    combined = b"".join(contents)
    pieces = bytearray()
    for offset in range(0, len(combined), piece_length):
        pieces.extend(hashlib.sha1(combined[offset : offset + piece_length]).digest())
    info = {
        b"name": name.encode(),
        b"piece length": piece_length,
        b"files": [{b"path": [file_name.encode()], b"length": len(content)} for file_name, content in zip(file_names, contents, strict=True)],
        b"pieces": bytes(pieces),
    }
    torrent_path = tmp_path / f"{name}.torrent"
    torrent_path.write_bytes(bencodepy.encode({b"info": info}))
    return torrent_path


def test_verify_torrent_defaults_to_torrent_directory_single_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """An omitted download path should resolve beside the torrent, not beside the process cwd."""
    content = b"default location"
    torrent_path = _write_single_file_test_torrent(tmp_path, "single.bin", content)
    (tmp_path / "single.bin").write_bytes(content)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)

    assert verify_torrent(torrent_path, options=VerificationOptions(no_progress=True)) is True


def test_verify_torrent_defaults_to_torrent_directory_multi_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Multi-file torrents should use the torrent-name directory beside the torrent by default."""
    contents = [b"A" * 8, b"B" * 8]
    torrent_path = _write_multi_file_test_torrent(tmp_path, "payload", ["file0.bin", "file1.bin"], contents)
    payload = tmp_path / "payload"
    payload.mkdir()
    for file_name, content in zip(["file0.bin", "file1.bin"], contents, strict=True):
        (payload / file_name).write_bytes(content)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)

    assert verify_torrent(torrent_path, options=VerificationOptions(no_progress=True)) is True


def test_orphan_listing_defaults_to_torrent_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """Orphan mode should use the same torrent-relative default root as verification."""
    contents = [b"A" * 8]
    torrent_path = _write_multi_file_test_torrent(tmp_path, "payload", ["file0.bin"], contents)
    payload = tmp_path / "payload"
    payload.mkdir()
    (payload / "file0.bin").write_bytes(contents[0])
    orphan = payload / "orphan.bin"
    orphan.write_bytes(b"orphan")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)

    assert verify_torrent(torrent_path, options=VerificationOptions(list_orphans=True)) is True
    combined = "".join(capsys.readouterr())
    assert str(orphan) in combined


def test_missing_file_skip_keeps_piece_stream_aligned(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A missing file should not cause byte-correct following files to be reported corrupt."""
    contents = [b"A" * 8, b"B" * 8]
    torrent_path = _write_multi_file_test_torrent(tmp_path, "payload", ["file0.bin", "file1.bin"], contents)
    payload = tmp_path / "download"
    payload.mkdir()
    file1 = payload / "file1.bin"
    file1.write_bytes(contents[1])

    result = verify_torrent(torrent_path, payload, VerificationOptions(no_progress=True, continue_on_error=True))

    assert result is False
    combined = "".join(capsys.readouterr())
    assert "The following files are missing" in combined
    assert "Hash mismatch at piece 1" not in combined
    assert f"Potentially corrupted file: {file1}" not in combined


def test_truncated_file_does_not_misalign_following_files(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A truncated file should not shift byte-correct following files into the wrong pieces."""
    contents = [b"A" * 8, b"B" * 8, b"C" * 8]
    torrent_path = _write_multi_file_test_torrent(tmp_path, "payload", ["file0.bin", "file1.bin", "file2.bin"], contents)
    payload = tmp_path / "download"
    payload.mkdir()
    file0 = payload / "file0.bin"
    file1 = payload / "file1.bin"
    file2 = payload / "file2.bin"
    file0.write_bytes(b"A" * 4)
    file1.write_bytes(contents[1])
    file2.write_bytes(contents[2])

    result = verify_torrent(torrent_path, payload, VerificationOptions(no_progress=True, continue_on_error=True))

    assert result is False
    combined = "".join(capsys.readouterr())
    assert "incorrect sizes" in combined
    assert f"Potentially corrupted file: {file0}" in combined
    assert f"Potentially corrupted file: {file1}" not in combined
    assert f"Potentially corrupted file: {file2}" not in combined


def test_oversized_file_does_not_misalign_following_files(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Extra bytes should be reported as a size error without corrupting the logical piece stream."""
    contents = [b"A" * 8, b"B" * 8]
    torrent_path = _write_multi_file_test_torrent(tmp_path, "payload", ["file0.bin", "file1.bin"], contents)
    payload = tmp_path / "download"
    payload.mkdir()
    (payload / "file0.bin").write_bytes(contents[0] + b"EXTRA")
    (payload / "file1.bin").write_bytes(contents[1])

    result = verify_torrent(torrent_path, payload, VerificationOptions(no_progress=True, continue_on_error=True))

    assert result is False
    combined = "".join(capsys.readouterr())
    assert "incorrect sizes" in combined
    assert "Hash mismatch" not in combined


def test_overwrite_empty_piece_repairs_correct_range(tmp_path: Path) -> None:
    """Overwrite repair should modify the mismatched piece and preserve following valid data."""
    expected = b"\x00" * 8 + b"ABCDEFGH"
    torrent_path = _write_single_file_test_torrent(tmp_path, "payload.bin", expected)
    payload = tmp_path / "download"
    payload.mkdir()
    payload_file = payload / "payload.bin"
    payload_file.write_bytes(b"XXXXXXXX" + b"ABCDEFGH")

    result = verify_torrent(torrent_path, payload, VerificationOptions(no_progress=True, overwrite_empty_pieces=True))

    assert result is True
    assert payload_file.read_bytes() == expected


def test_overwrite_empty_piece_spanning_multiple_files(tmp_path: Path) -> None:
    """Overwrite repair should use the correct logical offset in every contributing file."""
    contents = [b"\x00" * 6, b"\x00" * 2 + b"WXYZ"]
    torrent_path = _write_multi_file_test_torrent(tmp_path, "payload", ["file0.bin", "file1.bin"], contents)
    payload = tmp_path / "download"
    payload.mkdir()
    file0 = payload / "file0.bin"
    file1 = payload / "file1.bin"
    file0.write_bytes(b"A" * 6)
    file1.write_bytes(b"BBWXYZ")

    result = verify_torrent(torrent_path, payload, VerificationOptions(no_progress=True, overwrite_empty_pieces=True))

    assert result is True
    assert file0.read_bytes() == b"\x00" * 6
    assert file1.read_bytes() == b"\x00" * 2 + b"WXYZ"


def test_overwrite_empty_piece_dry_run_does_not_modify_data(tmp_path: Path) -> None:
    """Dry-run mode should report but not execute zero-piece overwrites."""
    expected = b"\x00" * 8
    torrent_path = _write_single_file_test_torrent(tmp_path, "payload.bin", expected)
    payload = tmp_path / "download"
    payload.mkdir()
    payload_file = payload / "payload.bin"
    original = b"XXXXXXXX"
    payload_file.write_bytes(original)

    result = verify_torrent(torrent_path, payload, VerificationOptions(no_progress=True, overwrite_empty_pieces=True, dry_run=True))

    assert result is False
    assert payload_file.read_bytes() == original


def test_custom_incomplete_prefix_is_resolved_and_restored(tmp_path: Path) -> None:
    """A custom prefix should be usable on later verification and restore runs."""
    content = b"correct data"
    torrent_path = _write_single_file_test_torrent(tmp_path, "file.bin", content, piece_length=16)
    payload = tmp_path / "download"
    payload.mkdir()
    incomplete_file = payload / "bad.file.bin"
    incomplete_file.write_bytes(content)

    result = verify_torrent(
        torrent_path,
        payload,
        VerificationOptions(no_progress=True, incomplete_prefix="bad.", restore_incomplete=True),
    )

    assert result is True
    assert (payload / "file.bin").exists()
    assert not incomplete_file.exists()


def test_default_incomplete_prefix_remains_recognized_when_custom_prefix_is_supplied(tmp_path: Path) -> None:
    """Supplying a custom prefix should not make existing default incomplete files invisible."""
    content = b"correct data"
    torrent_path = _write_single_file_test_torrent(tmp_path, "file.bin", content, piece_length=16)
    payload = tmp_path / "download"
    payload.mkdir()
    incomplete_file = payload / "incomplete.file.bin"
    incomplete_file.write_bytes(content)

    result = verify_torrent(
        torrent_path,
        payload,
        VerificationOptions(no_progress=True, mark_incomplete_prefix="bad.", restore_incomplete=True),
    )

    assert result is True
    assert (payload / "file.bin").exists()
    assert not incomplete_file.exists()


def test_verify_torrent_rejects_path_separator_in_incomplete_prefix(single_file_torrent: tuple[Path, Path], capsys: pytest.CaptureFixture[str]) -> None:
    """Incomplete prefixes must not be able to move renamed files outside their directory."""
    torrent_path, file_path = single_file_torrent

    assert verify_torrent(torrent_path, file_path.parent, VerificationOptions(no_progress=True, mark_incomplete_prefix="bad/")) is False
    combined = "".join(capsys.readouterr())
    assert "Invalid incomplete-file prefix" in combined


def test_restore_does_not_rename_legitimate_file_that_starts_with_incomplete_prefix(tmp_path: Path) -> None:
    """A torrent may legitimately contain a filename beginning with incomplete.; it must not be rewritten."""
    content = b"legitimate payload"
    torrent_path = _write_single_file_test_torrent(tmp_path, "incomplete.payload.bin", content, piece_length=32)
    payload = tmp_path / "download"
    payload.mkdir()
    payload_file = payload / "incomplete.payload.bin"
    payload_file.write_bytes(content)

    assert verify_torrent(torrent_path, payload, VerificationOptions(no_progress=True, restore_incomplete=True)) is True
    assert payload_file.exists()
    assert not (payload / "payload.bin").exists()


def test_overwrite_empty_final_piece_repairs_correct_range(tmp_path: Path) -> None:
    """A zero piece at EOF should be repaired at its real offset rather than treated as empty."""
    expected = b"ABCDEFGH" + b"\x00" * 8
    torrent_path = _write_single_file_test_torrent(tmp_path, "payload.bin", expected)
    payload = tmp_path / "download"
    payload.mkdir()
    payload_file = payload / "payload.bin"
    payload_file.write_bytes(b"ABCDEFGH" + b"XXXXXXXX")

    result = verify_torrent(torrent_path, payload, VerificationOptions(no_progress=True, overwrite_empty_pieces=True))

    assert result is True
    assert payload_file.read_bytes() == expected


def test_overwrite_empty_piece_ignores_implicit_padding(tmp_path: Path) -> None:
    """Padding contributions should remain implicit while real file contributions are repaired."""
    piece_length = 8
    combined = b"\x00" * 8
    pieces = hashlib.sha1(combined).digest()
    info = {
        b"name": b"payload",
        b"piece length": piece_length,
        b"files": [
            {b"path": [b"real.bin"], b"length": 6},
            {b"path": [b"_____padding_file_0"], b"length": 2, b"attr": b"p"},
        ],
        b"pieces": pieces,
    }
    torrent_path = tmp_path / "padding.torrent"
    torrent_path.write_bytes(bencodepy.encode({b"info": info}))
    payload = tmp_path / "download"
    payload.mkdir()
    real_file = payload / "real.bin"
    real_file.write_bytes(b"AAAAAA")

    result = verify_torrent(torrent_path, payload, VerificationOptions(no_progress=True, overwrite_empty_pieces=True))

    assert result is True
    assert real_file.read_bytes() == b"\x00" * 6
    assert not (payload / "_____padding_file_0").exists()


def test_verify_torrent_rejects_empty_incomplete_prefix(single_file_torrent: tuple[Path, Path], capsys: pytest.CaptureFixture[str]) -> None:
    """An empty prefix would make every filename look marked and must be rejected."""
    torrent_path, file_path = single_file_torrent

    assert verify_torrent(torrent_path, file_path.parent, VerificationOptions(no_progress=True, incomplete_prefix="")) is False
    combined = "".join(capsys.readouterr())
    assert "Invalid incomplete-file prefix" in combined


def test_oversized_file_is_marked_incomplete_even_when_piece_hashes_match(tmp_path: Path) -> None:
    """Incorrect file size is a verification failure even when all declared piece bytes are correct."""
    content = b"A" * 8
    torrent_path = _write_single_file_test_torrent(tmp_path, "file.bin", content)
    payload = tmp_path / "download"
    payload.mkdir()
    payload_file = payload / "file.bin"
    payload_file.write_bytes(content + b"EXTRA")

    result = verify_torrent(torrent_path, payload, VerificationOptions(no_progress=True, mark_incomplete_prefix="bad."))

    assert result is False
    assert not payload_file.exists()
    assert (payload / "bad.file.bin").exists()


def test_verify_torrent_single_file_exact_file_override(tmp_path: Path) -> None:
    """A non-directory download path remains an exact file override for single-file torrents."""
    content = b"exact override"
    torrent_path = _write_single_file_test_torrent(tmp_path, "original.bin", content, piece_length=16)
    exact_file = tmp_path / "custom-name.bin"
    exact_file.write_bytes(content)

    assert verify_torrent(torrent_path, exact_file, VerificationOptions(no_progress=True)) is True


def test_overwrite_multiple_empty_pieces_in_one_run(tmp_path: Path) -> None:
    """Multiple zero pieces should be repairable without restarting verification."""
    zero_piece = b"\x00" * 8
    middle_piece = b"ABCDEFGH"
    expected = zero_piece + middle_piece + zero_piece
    torrent_path = _write_single_file_test_torrent(tmp_path, "payload.bin", expected)
    payload = tmp_path / "download"
    payload.mkdir()
    payload_file = payload / "payload.bin"
    payload_file.write_bytes(b"XXXXXXXX" + middle_piece + b"YYYYYYYY")

    result = verify_torrent(torrent_path, payload, VerificationOptions(no_progress=True, overwrite_empty_pieces=True))

    assert result is True
    assert payload_file.read_bytes() == expected
