"""Unit tests for core helpers in check_by_torrent."""

import hashlib
from pathlib import Path

import bencodepy
import pytest

from check_by_torrent.check_by_torrent import (
    TorrentError,
    _prepare_verification_context,
    calculate_total_length,
    get_files,
    human_readable_size,
    pieces_generator,
)

PIECE_LENGTH = 16384  # 16KB pieces
FILE_LENGTH = 100


def test_human_readable_size() -> None:
    """Test human_readable_size function."""
    assert human_readable_size(0) == "0.0 B"
    assert human_readable_size(1023) == "1023.0 B"
    assert human_readable_size(1024) == "1.0 KB"
    assert human_readable_size(1024**2) == "1.0 MB"
    assert human_readable_size(1024**3) == "1.0 GB"
    assert human_readable_size(1024**4) == "1.0 TB"
    assert human_readable_size(1024**5) == "1.0 PB"


def test_calculate_total_length_single_file() -> None:
    """Test calculate_total_length with a single file torrent."""
    info = {
        b"name": b"test.txt",
        b"piece length": PIECE_LENGTH,
        b"pieces": b"12345678901234567890",
        b"length": FILE_LENGTH,
    }
    assert calculate_total_length(info) == FILE_LENGTH


def test_get_files_single_file(temp_dir: Path) -> None:
    """Test get_files with a single file torrent."""
    info = {
        b"name": b"test_file.txt",
        b"piece length": PIECE_LENGTH,
        b"pieces": b"12345678901234567890",
        b"length": FILE_LENGTH,
    }
    files = get_files(info, temp_dir)
    assert len(files) == 1
    assert files[0][0] == temp_dir / "test_file.txt"
    assert files[0][1] == FILE_LENGTH


def test_get_files_single_file_with_alt_file(temp_dir: Path) -> None:
    """Ensure alternate file path is respected even if it does not exist yet."""
    target_file = temp_dir / "custom.bin"
    info = {b"name": b"ignored.bin", b"length": FILE_LENGTH}
    files = get_files(info, target_file)
    assert files == [(target_file, FILE_LENGTH)]


def test_get_files_multi_file_with_alt_path_bytes(temp_dir: Path) -> None:
    """Ensure multi-file torrents honor alternate root paths provided as bytes."""
    alt_root = temp_dir / "alt_root"
    alt_root.mkdir()
    info = {
        b"name": b"original",
        b"files": [
            {b"path": [b"dir", b"a.bin"], b"length": 10},
            {b"path": [b"b.bin"], b"length": 20},
        ],
    }
    files = get_files(info, str(alt_root).encode())
    expected = [
        (alt_root / "dir" / "a.bin", 10),
        (alt_root / "b.bin", 20),
    ]
    assert files == expected


def test_calculate_total_length_invalid_info() -> None:
    """calculate_total_length should raise for missing length details."""
    with pytest.raises(TorrentError):
        calculate_total_length({b"name": b"broken"})


def test_pieces_generator_missing_piece_length() -> None:
    """pieces_generator should raise when piece length metadata is absent."""
    info = {b"name": b"bad"}
    generator = pieces_generator(info)
    with pytest.raises(TorrentError):
        next(generator)


def test_pieces_generator_with_missing_files(temp_dir: Path) -> None:
    """pieces_generator should treat missing files as zero bytes when missing_files is provided."""
    piece_length = 8
    file_data = b"Hello World"  # 11 bytes, will span 2 pieces: 8 + 3
    missing_file = temp_dir / "missing.txt"

    info = {
        b"name": b"test",
        b"piece length": piece_length,
        b"length": len(file_data),
        b"pieces": hashlib.sha1(file_data).digest(),
    }

    # Create resolved files list with the missing file
    resolved_files = [(missing_file, len(file_data))]
    missing_files = {missing_file}

    # Generate pieces - should treat missing file as zeros
    generator = pieces_generator(info, resolved_files=resolved_files, missing_files=missing_files)
    pieces = list(generator)

    # Should generate two pieces of zeros (8 bytes + 3 bytes)
    expected_pieces = [b"\x00" * 8, b"\x00" * 3]
    expected_pieces_count = 2
    assert len(pieces) == expected_pieces_count
    assert pieces == expected_pieces


def test_piece_generator_with_padding(temp_dir: Path) -> None:
    """Test pieces_generator with padding files."""
    # Constants for test values
    expected_pieces_count = 2
    zero_byte = b"\x00"

    test_file = temp_dir / "test.txt"
    test_file.write_bytes(b"hello")

    # Create torrent info with padding
    info = {
        b"name": b"test",
        b"piece length": 8,
        b"pieces": b"\x00" * 20 + b"\x00" * 20,  # Two pieces of zeros
        b"files": [
            {b"length": 5, b"path": [b"test.txt"]},
            {b"length": 6, b"path": [b"_____padding_file_1"], b"attr": b"p"},  # 6 bytes padding
        ],
    }

    pieces = list(pieces_generator(info, temp_dir))

    # Should generate two pieces: "hello" + 3 zeros, then 3 zeros
    expected_pieces = [b"hello" + zero_byte * 3, zero_byte * 3]
    assert len(pieces) == expected_pieces_count
    assert pieces == expected_pieces


def test_prepare_context_display_length_excludes_padding(tmp_path: Path) -> None:
    """Verification context display length should exclude BEP47 padding bytes."""

    piece_length = 8
    file0 = b"A" * 6
    padding = b"\x00" * 4
    file1 = b"B" * 6
    combined = file0 + padding + file1

    files_meta = [
        {b"path": [b"tea", b"file0.bin"], b"length": len(file0)},
        {b"path": [b"tea", b"_____padding_file_0"], b"length": len(padding), b"attr": b"p"},
        {b"path": [b"tea", b"file1.bin"], b"length": len(file1)},
    ]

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

    context = _prepare_verification_context(torrent_path, None)
    assert context.total_length == len(combined)
    assert context.display_length == len(file0) + len(file1)
    assert set(context.padding_files.keys()) == {tmp_path / "padding" / "tea" / "_____padding_file_0"}


def test_get_files_rejects_path_traversal(temp_dir: Path) -> None:
    """Path components must not escape the download root."""
    info = {
        b"name": b"base",
        b"files": [{b"path": [b"..", b"outside.bin"], b"length": 10}],
    }
    with pytest.raises(TorrentError, match="unsafe file path component"):
        get_files(info, temp_dir)


def test_get_files_rejects_absolute_path_component(temp_dir: Path) -> None:
    """Absolute path components must not discard the download root."""
    info = {
        b"name": b"base",
        b"files": [{b"path": [b"/tmp/outside.bin"], b"length": 10}],
    }
    with pytest.raises(TorrentError, match="unsafe file path component"):
        get_files(info, temp_dir)


def test_get_files_rejects_unsafe_torrent_name(temp_dir: Path) -> None:
    """The torrent name itself is validated as a single safe component."""
    info = {b"name": b"..", b"length": FILE_LENGTH}
    with pytest.raises(TorrentError, match="unsafe torrent name"):
        get_files(info, temp_dir)


def test_pieces_generator_reads_exact_declared_file_length(temp_dir: Path) -> None:
    """Oversized files should not move following bytes into the wrong pieces."""
    test_file = temp_dir / "oversized.bin"
    test_file.write_bytes(b"abcdefEXTRA")
    info = {
        b"name": b"oversized.bin",
        b"piece length": 4,
        b"length": 6,
        b"pieces": b"",
    }

    pieces = list(pieces_generator(info, temp_dir))

    assert pieces == [b"abcd", b"ef"]


def test_pieces_generator_zero_fills_truncated_file_tail(temp_dir: Path) -> None:
    """Truncated files should keep their declared positions in the piece stream."""
    test_file = temp_dir / "truncated.bin"
    test_file.write_bytes(b"ab")
    info = {
        b"name": b"truncated.bin",
        b"piece length": 4,
        b"length": 6,
        b"pieces": b"",
    }

    pieces = list(pieces_generator(info, temp_dir))

    assert pieces == [b"ab\x00\x00", b"\x00\x00"]


def test_get_files_rejects_symlink_escaping_download_root(temp_dir: Path) -> None:
    """Symlinks inside the payload root must not redirect verification outside it."""
    root = temp_dir / "root"
    root.mkdir()
    outside = temp_dir / "outside.bin"
    outside.write_bytes(b"outside")
    (root / "link.bin").symlink_to(outside)
    info = {
        b"name": b"base",
        b"files": [{b"path": [b"link.bin"], b"length": 7}],
    }

    with pytest.raises(TorrentError, match="escapes download directory"):
        get_files(info, root)


def test_pieces_generator_rejects_zero_piece_length() -> None:
    """Piece length must be positive to avoid invalid generator behavior."""
    info = {b"name": b"bad", b"piece length": 0, b"length": 1}
    generator = pieces_generator(info)
    with pytest.raises(TorrentError, match="piece length must be positive"):
        next(generator)


def test_get_files_rejects_negative_file_length(temp_dir: Path) -> None:
    """Negative lengths are invalid torrent metadata."""
    info = {b"name": b"file.bin", b"length": -1}
    with pytest.raises(TorrentError, match="negative file length"):
        get_files(info, temp_dir)
