"""Unit tests for piece-level verification helpers and failure paths."""

import hashlib
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import check_by_torrent.check_by_torrent as cbt
from check_by_torrent.check_by_torrent import (
    HashMismatchReport,
    PieceFileTracker,
    PieceVerificationOptions,
    PieceVerificationState,
    PieceWorkItem,
    TorrentError,
    VerificationContext,
    _attempt_zero_piece_repair,
    _build_piece_work_item,
    _finish_piece_verification,
    _overwrite_piece_with_zeros,
    _piece_length_for_index,
    _piece_length_is_valid,
    _read_next_generated_piece,
    _read_piece_from_contributions,
    _report_hash_mismatch,
    _report_piece_hash_mismatch,
    _should_skip_missing_piece,
    _verify_pieces_with_context,
)

PIECE_LENGTH_8 = 8
PHYSICAL_LENGTH_4 = 4
EXPECTED_UPDATE_CALLS = 2


class MessageWriter:
    """Collect writer messages for assertions."""

    def __init__(self) -> None:
        self.messages: list[str] = []

    def write(self, message: str) -> None:
        self.messages.append(message)


def _single_file_context(
    file_path: Path,
    expected_data: bytes,
    *,
    piece_length: int = 4,
    total_length: int | None = None,
    piece_hashes: list[bytes] | None = None,
) -> VerificationContext:
    declared_length = len(expected_data) if total_length is None else total_length
    hashes = piece_hashes
    if hashes is None:
        hashes = [hashlib.sha1(expected_data[offset : offset + piece_length]).digest() for offset in range(0, len(expected_data), piece_length)]
    info = {
        b"name": file_path.name.encode(),
        b"piece length": piece_length,
        b"length": len(expected_data),
        b"pieces": b"".join(hashes),
    }
    return VerificationContext(
        info=info,
        piece_hashes=hashes,
        total_length=declared_length,
        display_length=declared_length,
        display_name=file_path.name,
        files=[(file_path, len(expected_data))],
        padding_files={},
        effective_alt_path=file_path.parent,
    )


def _piece_info(
    file_path: Path,
    *,
    expected_data: bytes = b"\x00" * 4,
    offset: int = 0,
    size: int = 4,
) -> PieceWorkItem:
    return PieceWorkItem(
        index=0,
        expected_hash=hashlib.sha1(expected_data).digest(),
        expected_length=len(expected_data),
        offset_contributions=[(file_path, size, offset)],
        piece_paths=[file_path],
        physical_length=size,
    )


class TestPieceMetadata:
    """Piece sizing, tracking, and generated-piece consumption."""

    @pytest.mark.parametrize(
        ("piece_index", "total_pieces", "total_length", "expected"),
        [
            (0, 0, 0, 0),
            (0, 3, 12, 4),
            (1, 3, 12, 4),
            (2, 3, 10, 2),
            (2, 3, 12, 4),
        ],
    )
    def test_piece_length_for_index(self, piece_index: int, total_pieces: int, total_length: int, expected: int) -> None:
        assert _piece_length_for_index(4, total_length, piece_index, total_pieces) == expected

    def test_build_piece_work_item_computes_offsets_paths_and_physical_length(self, tmp_path: Path) -> None:
        padding = tmp_path / "pad.bin"
        real = tmp_path / "real.bin"
        tracker = PieceFileTracker([(padding, 4), (real, 4)])
        context = VerificationContext(
            info={b"piece length": 8},
            piece_hashes=[b"x" * 20],
            total_length=8,
            display_length=4,
            display_name="test",
            files=[(padding, 4), (real, 4)],
            padding_files={padding: 4},
        )

        item = _build_piece_work_item(tracker, 0, b"x" * 20, context, {padding})

        assert item.expected_length == PIECE_LENGTH_8
        assert item.offset_contributions == [(padding, 4, 0), (real, 4, 0)]
        assert item.piece_paths == [padding, real]
        assert item.physical_length == PHYSICAL_LENGTH_4

    def test_read_next_generated_piece_reports_exhaustion(self) -> None:
        generator = (piece for piece in [b"one"])
        pbar = MagicMock()

        assert _read_next_generated_piece(generator, pbar) == b"one"
        assert _read_next_generated_piece(generator, pbar) is None
        pbar.write.assert_called_once_with("\nError: Ran out of data while hashing pieces")

    def test_should_skip_missing_piece_requires_continue_and_missing_contribution(self, tmp_path: Path) -> None:
        missing = tmp_path / "missing.bin"
        present = tmp_path / "present.bin"

        assert _should_skip_missing_piece([missing], PieceVerificationOptions(continue_on_hash_mismatch=True, missing_files={missing})) is True
        assert _should_skip_missing_piece([present], PieceVerificationOptions(continue_on_hash_mismatch=True, missing_files={missing})) is False
        assert _should_skip_missing_piece([missing], PieceVerificationOptions(continue_on_hash_mismatch=False, missing_files={missing})) is False
        assert _should_skip_missing_piece([missing], PieceVerificationOptions(continue_on_hash_mismatch=True)) is False

    def test_piece_length_validation_accepts_allowed_or_matching_lengths(self) -> None:
        item = _piece_info(Path("file.bin"))
        pbar = MagicMock()

        assert _piece_length_is_valid(2, item, PieceVerificationOptions(allow_length_mismatch=True), pbar) is True
        assert _piece_length_is_valid(4, item, PieceVerificationOptions(), pbar) is True
        pbar.write.assert_not_called()

    def test_piece_length_validation_rejects_unexpected_length(self) -> None:
        item = _piece_info(Path("file.bin"))
        pbar = MagicMock()

        assert _piece_length_is_valid(2, item, PieceVerificationOptions(), pbar) is False
        pbar.write.assert_called_once()
        assert "expected 4.0 B but read 2.0 B" in pbar.write.call_args[0][0]


class TestPieceIO:
    """Exact-offset reads and overwrite failure behavior."""

    def test_read_piece_from_contributions_reads_requested_offsets(self, tmp_path: Path) -> None:
        file_path = tmp_path / "file.bin"
        file_path.write_bytes(b"0123456789")

        assert _read_piece_from_contributions([(file_path, 4, 2)], set(), None) == b"2345"

    def test_read_piece_from_contributions_zero_fills_padding_missing_and_short_file(self, tmp_path: Path) -> None:
        real = tmp_path / "real.bin"
        padding = tmp_path / "pad.bin"
        missing = tmp_path / "missing.bin"
        short = tmp_path / "short.bin"
        real.write_bytes(b"ab")
        short.write_bytes(b"cd")

        result = _read_piece_from_contributions(
            [(padding, 2, 0), (missing, 1, 0), (real, 2, 0), (short, 4, 0), (real, 0, 0)],
            {padding},
            {missing},
        )

        assert result == b"\x00\x00\x00ab" + b"cd\x00\x00"

    def test_read_piece_from_contributions_wraps_os_errors(self, tmp_path: Path) -> None:
        missing = tmp_path / "missing.bin"

        with pytest.raises(TorrentError, match="Error reading file"):
            _read_piece_from_contributions([(missing, 4, 0)], set(), None)

    def test_overwrite_reports_partial_write(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        file_path = tmp_path / "file.bin"
        file_path.write_bytes(b"abcdef")
        writer = MessageWriter()

        class PartialWriter:
            def __enter__(self) -> "PartialWriter":
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def seek(self, offset: int) -> None:
                assert offset == 1

            def write(self, data: bytes) -> int:
                return len(data) - 1

        original_open = Path.open

        def fake_open(self: Path, *args: object, **kwargs: object) -> object:
            if self == file_path:
                return PartialWriter()
            return original_open(self, *args, **kwargs)

        monkeypatch.setattr(Path, "open", fake_open)
        assert _overwrite_piece_with_zeros([(file_path, 4, 1)], writer) is False
        assert any("wrote 3 of 4 bytes" in message for message in writer.messages)

    def test_overwrite_reports_os_error(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        file_path = tmp_path / "file.bin"
        file_path.write_bytes(b"abcdef")
        writer = MessageWriter()
        original_open = Path.open

        def fake_open(self: Path, *args: object, **kwargs: object) -> object:
            if self == file_path:
                raise OSError("permission denied")
            return original_open(self, *args, **kwargs)

        monkeypatch.setattr(Path, "open", fake_open)
        assert _overwrite_piece_with_zeros([(file_path, 4, 1)], writer) is False
        assert any("Error overwriting file" in message for message in writer.messages)


class TestZeroPieceRepair:
    """Repair attempt outcomes are explicit and do not mutate dry-run data."""

    def test_repair_is_not_attempted_when_disabled_or_hash_is_not_zero(self, tmp_path: Path) -> None:
        file_path = tmp_path / "file.bin"
        item = _piece_info(file_path)
        current_hash = hashlib.sha1(b"xxxx").digest()

        assert _attempt_zero_piece_repair(item, PieceVerificationOptions(), set(), MessageWriter(), current_hash) == (False, current_hash)

        non_zero_item = PieceWorkItem(
            index=0,
            expected_hash=hashlib.sha1(b"abcd").digest(),
            expected_length=4,
            offset_contributions=item.offset_contributions,
            piece_paths=item.piece_paths,
            physical_length=4,
        )
        options = PieceVerificationOptions(overwrite_empty_pieces=True)
        assert _attempt_zero_piece_repair(non_zero_item, options, set(), MessageWriter(), current_hash) == (False, current_hash)

    def test_repair_successfully_zeros_and_rehashes_piece(self, tmp_path: Path) -> None:
        file_path = tmp_path / "file.bin"
        file_path.write_bytes(b"xxxx")
        item = _piece_info(file_path)
        writer = MessageWriter()
        current_hash = hashlib.sha1(b"xxxx").digest()

        succeeded, repaired_hash = _attempt_zero_piece_repair(item, PieceVerificationOptions(overwrite_empty_pieces=True), set(), writer, current_hash)

        assert succeeded is True
        assert repaired_hash == item.expected_hash
        assert file_path.read_bytes() == b"\x00" * 4
        assert any("successfully overwritten and verified" in message for message in writer.messages)

    def test_repair_dry_run_does_not_modify_or_reread(self, tmp_path: Path) -> None:
        file_path = tmp_path / "file.bin"
        file_path.write_bytes(b"xxxx")
        item = _piece_info(file_path)
        current_hash = hashlib.sha1(b"xxxx").digest()

        succeeded, repaired_hash = _attempt_zero_piece_repair(
            item,
            PieceVerificationOptions(overwrite_empty_pieces=True, dry_run=True),
            set(),
            MessageWriter(),
            current_hash,
        )

        assert succeeded is False
        assert repaired_hash == current_hash
        assert file_path.read_bytes() == b"xxxx"

    def test_repair_returns_original_hash_when_overwrite_fails(self, tmp_path: Path) -> None:
        missing = tmp_path / "missing.bin"
        item = _piece_info(missing)
        current_hash = hashlib.sha1(b"xxxx").digest()

        succeeded, repaired_hash = _attempt_zero_piece_repair(item, PieceVerificationOptions(overwrite_empty_pieces=True), set(), MessageWriter(), current_hash)

        assert succeeded is False
        assert repaired_hash == current_hash

    def test_repair_reports_reread_errors(self, tmp_path: Path) -> None:
        file_path = tmp_path / "file.bin"
        item = _piece_info(file_path)
        writer = MessageWriter()
        current_hash = hashlib.sha1(b"xxxx").digest()

        with (
            patch.object(cbt, "_overwrite_piece_with_zeros", return_value=True),
            patch.object(cbt, "_read_piece_from_contributions", side_effect=TorrentError("read failed")),
        ):
            succeeded, repaired_hash = _attempt_zero_piece_repair(
                item,
                PieceVerificationOptions(overwrite_empty_pieces=True),
                set(),
                writer,
                current_hash,
            )

        assert succeeded is False
        assert repaired_hash == current_hash
        assert any("Error re-reading piece 0 after overwrite" in message for message in writer.messages)

    def test_repair_reports_hash_still_mismatched_after_reread(self, tmp_path: Path) -> None:
        file_path = tmp_path / "file.bin"
        item = _piece_info(file_path)
        writer = MessageWriter()
        current_hash = hashlib.sha1(b"xxxx").digest()

        with (
            patch.object(cbt, "_overwrite_piece_with_zeros", return_value=True),
            patch.object(cbt, "_read_piece_from_contributions", return_value=b"yyyy"),
        ):
            succeeded, repaired_hash = _attempt_zero_piece_repair(
                item,
                PieceVerificationOptions(overwrite_empty_pieces=True),
                set(),
                writer,
                current_hash,
            )

        assert succeeded is False
        assert repaired_hash == hashlib.sha1(b"yyyy").digest()
        assert any("overwrite failed - hash still doesn't match" in message for message in writer.messages)


class TestMismatchReporting:
    """Hash mismatch deduplication and incomplete renaming behavior."""

    def test_piece_mismatch_is_reported_once_per_file(self, tmp_path: Path) -> None:
        file_path = tmp_path / "file.bin"
        item = _piece_info(file_path, expected_data=b"abcd")
        state = PieceVerificationState()
        writer = MessageWriter()
        actual_hash = hashlib.sha1(b"xxxx").digest()

        _report_piece_hash_mismatch(item, actual_hash, PieceVerificationOptions(), state, writer)
        _report_piece_hash_mismatch(item, actual_hash, PieceVerificationOptions(), state, writer)

        assert sum("Hash mismatch at piece" in message for message in writer.messages) == 1
        assert state.reported_hash_mismatches == {file_path}

    def test_multifile_hash_mismatch_marks_each_file_incomplete(self, tmp_path: Path) -> None:
        file0 = tmp_path / "file0.bin"
        file1 = tmp_path / "file1.bin"
        file0.write_bytes(b"a")
        file1.write_bytes(b"b")
        writer = MessageWriter()
        report = HashMismatchReport(
            pbar=writer,
            piece_index=0,
            piece_files=[file0, file1],
            expected_hash=b"x" * 20,
            actual_hash=b"y" * 20,
            mark_incomplete_prefix="bad.",
        )

        _report_hash_mismatch(report)

        assert (tmp_path / "bad.file0.bin").exists()
        assert (tmp_path / "bad.file1.bin").exists()
        assert not file0.exists()
        assert not file1.exists()

    def test_finish_piece_verification_rejects_incomplete_byte_accounting(self) -> None:
        pbar = MagicMock()
        state = PieceVerificationState(bytes_processed=3)

        assert _finish_piece_verification(state, 4, PieceVerificationOptions(), pbar) is False
        pbar.write.assert_called_once()
        assert "Expected 4.0 B but processed 3.0 B" in pbar.write.call_args[0][0]

    def test_finish_piece_verification_reflects_hash_failures(self) -> None:
        pbar = MagicMock()
        assert _finish_piece_verification(PieceVerificationState(bytes_processed=4), 4, PieceVerificationOptions(), pbar) is True
        assert _finish_piece_verification(PieceVerificationState(bytes_processed=4, verification_failed=True), 4, PieceVerificationOptions(), pbar) is False


class TestVerifyPiecesWithContext:
    """End-to-end piece verification behavior using tiny in-memory torrents."""

    def test_valid_piece_verifies_successfully(self, tmp_path: Path) -> None:
        file_path = tmp_path / "file.bin"
        file_path.write_bytes(b"abcd")
        context = _single_file_context(file_path, b"abcd")
        pbar = MagicMock()

        assert _verify_pieces_with_context(context, None, pbar, piece_options=PieceVerificationOptions(resolved_files=context.files)) is True
        pbar.update.assert_called_with(4)

    def test_hash_mismatch_fails_and_reports_file(self, tmp_path: Path) -> None:
        file_path = tmp_path / "file.bin"
        file_path.write_bytes(b"xxxx")
        context = _single_file_context(file_path, b"abcd")
        pbar = MagicMock()

        assert _verify_pieces_with_context(context, None, pbar, piece_options=PieceVerificationOptions(resolved_files=context.files)) is False
        assert any("Hash mismatch at piece 0" in call[0][0] for call in pbar.write.call_args_list)

    def test_continue_on_hash_mismatch_processes_all_pieces_but_reports_file_once(self, tmp_path: Path) -> None:
        file_path = tmp_path / "file.bin"
        file_path.write_bytes(b"xxxxxxxx")
        context = _single_file_context(file_path, b"abcdabcd")
        pbar = MagicMock()
        options = PieceVerificationOptions(resolved_files=context.files, continue_on_hash_mismatch=True, allow_length_mismatch=True)

        assert _verify_pieces_with_context(context, None, pbar, piece_options=options) is False
        mismatch_messages = [call for call in pbar.write.call_args_list if "Hash mismatch at piece" in call[0][0]]
        assert len(mismatch_messages) == 1
        assert pbar.update.call_count == EXPECTED_UPDATE_CALLS

    def test_generator_exhaustion_is_reported_as_error(self, tmp_path: Path) -> None:
        file_path = tmp_path / "file.bin"
        file_path.write_bytes(b"abcd")
        good_hash = hashlib.sha1(b"abcd").digest()
        context = _single_file_context(file_path, b"abcd", piece_hashes=[good_hash, good_hash])
        pbar = MagicMock()

        assert _verify_pieces_with_context(context, None, pbar, piece_options=PieceVerificationOptions(resolved_files=context.files)) is False
        pbar.write.assert_any_call("\nError: Ran out of data while hashing pieces")

    def test_length_mismatch_returns_false_immediately_when_not_allowed(self, tmp_path: Path) -> None:
        file_path = tmp_path / "file.bin"
        file_path.write_bytes(b"ab")
        context = _single_file_context(file_path, b"ab", total_length=4)
        pbar = MagicMock()

        assert _verify_pieces_with_context(context, None, pbar, piece_options=PieceVerificationOptions(resolved_files=context.files)) is False
        assert any("expected 4.0 B but read 2.0 B" in call[0][0] for call in pbar.write.call_args_list)

    def test_final_byte_accounting_fails_when_piece_hash_inventory_is_incomplete(self, tmp_path: Path) -> None:
        file_path = tmp_path / "file.bin"
        file_path.write_bytes(b"abcdabcd")
        first_piece_hash = hashlib.sha1(b"abcd").digest()
        context = _single_file_context(file_path, b"abcdabcd", piece_hashes=[first_piece_hash])
        pbar = MagicMock()
        options = PieceVerificationOptions(resolved_files=context.files)

        assert _verify_pieces_with_context(context, None, pbar, piece_options=options) is False
        assert any("Expected 8.0 B but processed 4.0 B" in call[0][0] for call in pbar.write.call_args_list)

    def test_successful_zero_piece_repair_is_not_counted_twice(self, tmp_path: Path) -> None:
        file_path = tmp_path / "file.bin"
        file_path.write_bytes(b"xxxx")
        context = _single_file_context(file_path, b"\x00" * 4)
        pbar = MagicMock()
        options = PieceVerificationOptions(resolved_files=context.files, overwrite_empty_pieces=True)

        assert _verify_pieces_with_context(context, None, pbar, piece_options=options) is True
        assert file_path.read_bytes() == b"\x00" * 4
        pbar.update.assert_called_once_with(4)
        assert any("successfully overwritten and verified" in call[0][0] for call in pbar.write.call_args_list)

    def test_missing_file_piece_is_consumed_then_skipped(self, tmp_path: Path) -> None:
        file0 = tmp_path / "file0.bin"
        file1 = tmp_path / "file1.bin"
        file1.write_bytes(b"efgh")
        piece_length = 8
        expected = b"\x00" * 4 + b"efgh"
        piece_hash = hashlib.sha1(expected).digest()
        info = {
            b"name": b"root",
            b"piece length": piece_length,
            b"files": [{b"path": [b"file0.bin"], b"length": 4}, {b"path": [b"file1.bin"], b"length": 4}],
            b"pieces": piece_hash,
        }
        files = [(file0, 4), (file1, 4)]
        context = VerificationContext(
            info=info,
            piece_hashes=[piece_hash],
            total_length=8,
            display_length=8,
            display_name="root",
            files=files,
            padding_files={},
            effective_alt_path=tmp_path,
        )
        pbar = MagicMock()
        options = PieceVerificationOptions(
            resolved_files=files,
            missing_files={file0},
            continue_on_hash_mismatch=True,
            allow_length_mismatch=True,
        )

        assert _verify_pieces_with_context(context, tmp_path, pbar, piece_options=options) is True
        pbar.update.assert_called_once_with(8)
        assert not any("Hash mismatch" in call[0][0] for call in pbar.write.call_args_list)
