"""Negative-path and edge-case tests for validation and file handling helpers."""

import hashlib
from pathlib import Path
from unittest.mock import MagicMock, patch

import bencodepy
import pytest

from check_by_torrent.check_by_torrent import (
    PieceFileTracker,
    SimpleProgress,
    TorrentError,
    VerificationContext,
    VerificationOptions,
    _collect_file_size_mismatches,
    _collect_missing_files,
    _decode_path_component,
    _effective_alt_path,
    _ensure_path_within_directory,
    _get_padding_files,
    _handle_orphaned_files,
    _incomplete_candidate_paths,
    _incomplete_prefixes,
    _inspect_payload_files,
    _is_padding_file,
    _is_unsafe_path_component,
    _PlainWriter,
    _prepare_verification_context,
    _rename_incomplete_file,
    _resolve_file_paths,
    _restore_incomplete_files,
    _torrent_file_path,
    _TqdmWriter,
    _validate_incomplete_prefix,
    _validated_length,
    calculate_total_length,
    get_files,
    pieces_generator,
    verify_torrent,
)

PROGRESS_TOTAL = 10
PROGRESS_UPDATE = 4
COMBINED_LENGTH = 10


class MessageWriter:
    """Collect writer messages for assertions."""

    def __init__(self) -> None:
        self.messages: list[str] = []

    def write(self, message: str) -> None:
        self.messages.append(message)


def _verification_context(files: list[tuple[Path, int]], info: dict[bytes, object] | None = None) -> VerificationContext:
    return VerificationContext(
        info=info or {},
        piece_hashes=[],
        total_length=sum(size for _, size in files),
        display_length=sum(size for _, size in files),
        display_name="test",
        files=files,
        padding_files={},
    )


def _write_multi_file_torrent(tmp_path: Path) -> tuple[Path, Path, Path]:
    root = tmp_path / "root"
    root.mkdir()
    payload_path = root / "file.bin"
    payload_path.write_bytes(b"corrupt")
    piece_length = 4
    torrent_path = tmp_path / "multi.torrent"
    torrent_path.write_bytes(
        bencodepy.encode(
            {
                b"info": {
                    b"name": b"root",
                    b"piece length": piece_length,
                    b"files": [{b"path": [b"file.bin"], b"length": 4}],
                    b"pieces": hashlib.sha1(b"abcd").digest(),
                }
            }
        )
    )
    return torrent_path, root, payload_path


def _write_single_file_torrent(tmp_path: Path, payload: bytes, name: str = "payload.bin") -> tuple[Path, Path]:
    payload_path = tmp_path / name
    payload_path.write_bytes(payload)
    piece_length = 4
    pieces = b"".join(hashlib.sha1(payload[offset : offset + piece_length]).digest() for offset in range(0, len(payload), piece_length))
    torrent_path = tmp_path / "test.torrent"
    torrent_path.write_bytes(
        bencodepy.encode(
            {
                b"info": {
                    b"name": name.encode(),
                    b"piece length": piece_length,
                    b"length": len(payload),
                    b"pieces": pieces,
                }
            }
        )
    )
    return torrent_path, payload_path


class TestSimpleInfrastructure:
    """Observable behavior for progress and writer adapters."""

    def test_simple_progress_tracks_updates_and_writes_messages(self, capsys: pytest.CaptureFixture[str]) -> None:
        with SimpleProgress(10) as progress:
            progress.update(4)
            progress.set_postfix(file="ignored")
            progress.write("hello")

        assert progress.total == PROGRESS_TOTAL
        assert progress.current == PROGRESS_UPDATE
        assert "hello" in capsys.readouterr().out

    def test_plain_and_tqdm_writers_forward_messages(self, capsys: pytest.CaptureFixture[str]) -> None:
        _PlainWriter().write("plain")
        pbar = MagicMock()
        _TqdmWriter(pbar).write("progress")

        assert "plain" in capsys.readouterr().out
        pbar.write.assert_called_once_with("progress")

    def test_tracker_advance_merges_adjacent_contributions_for_same_file(self) -> None:
        tracker = PieceFileTracker([])
        contributions = [(Path("file.bin"), 2, 0), (Path("file.bin"), 3, 2)]
        with patch.object(tracker, "advance_with_offsets", return_value=contributions):
            assert tracker.advance(5) == [(Path("file.bin"), 5)]


class TestMetadataValidation:
    """Malformed torrent metadata must fail closed with TorrentError."""

    @pytest.mark.parametrize("component", ["", ".", "..", "a/b", "a\\b", "a\x00b", "C:", "c:temp", "Z:file"])
    def test_unsafe_path_components_are_rejected(self, component: str) -> None:
        assert _is_unsafe_path_component(component) is True

    @pytest.mark.parametrize("component", ["file.bin", "..file", "file..", "user:file", "1:file", "日本語.txt"])
    def test_safe_path_components_are_accepted(self, component: str) -> None:
        assert _is_unsafe_path_component(component) is False

    @pytest.mark.parametrize("value", [123, None, ["nested"]])
    def test_decode_path_component_rejects_non_string_types(self, value: object) -> None:
        with pytest.raises(TorrentError, match="invalid torrent name"):
            _decode_path_component(value, "torrent name")

    def test_decode_path_component_accepts_bytes_and_strings(self) -> None:
        assert _decode_path_component(b"payload.bin", "torrent name") == "payload.bin"
        assert _decode_path_component("payload.bin", "torrent name") == "payload.bin"

    def test_decode_path_component_rejects_invalid_utf8(self) -> None:
        with pytest.raises(TorrentError, match="invalid UTF-8"):
            _decode_path_component(b"\xff", "torrent name")

    def test_torrent_file_path_rejects_empty_path_list(self, tmp_path: Path) -> None:
        with pytest.raises(TorrentError, match="invalid file path"):
            _torrent_file_path(tmp_path, {b"path": []})

    def test_ensure_path_within_directory_wraps_resolution_errors(self, tmp_path: Path) -> None:
        with patch.object(Path, "resolve", side_effect=OSError("resolve failed")):
            with pytest.raises(TorrentError, match="unable to resolve path"):
                _ensure_path_within_directory(tmp_path / "file", tmp_path)

    @pytest.mark.parametrize("value", ["not-an-int", None, object()])
    def test_validated_length_rejects_non_numeric_values(self, value: object) -> None:
        with pytest.raises(TorrentError, match="invalid file length"):
            _validated_length(value, "file length")

    def test_validated_length_rejects_negative_values(self) -> None:
        with pytest.raises(TorrentError, match="negative file length"):
            _validated_length(-1, "file length")

    def test_is_padding_file_accepts_string_attrs_and_padding_filename(self) -> None:
        assert _is_padding_file({b"attr": "xp"}) is True
        assert _is_padding_file({b"path": [b"dir", b"_____padding_file_2"]}) is True
        assert _is_padding_file({b"path": [b"dir", b"regular.bin"]}) is False

    def test_is_padding_file_survives_unstringifiable_path_component(self) -> None:
        class ExplodingString:
            def __str__(self) -> str:
                raise ValueError("cannot stringify")

        assert _is_padding_file({b"path": [ExplodingString()]}) is False

    def test_get_padding_files_rejects_incomplete_metadata(self) -> None:
        info = {b"files": [{b"path": [b"_____padding_file_0"], b"length": 4}]}
        with pytest.raises(TorrentError, match="Invalid torrent info"):
            _get_padding_files(info)

    def test_get_files_single_file_defaults_to_current_directory(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.chdir(tmp_path)
        info = {b"name": b"payload.bin", b"length": 4}
        assert get_files(info) == [(Path("payload.bin"), 4)]

    def test_get_files_rejects_missing_length_metadata(self, tmp_path: Path) -> None:
        with pytest.raises(TorrentError, match="Invalid torrent info"):
            get_files({b"name": b"payload.bin"}, tmp_path)

    def test_effective_alt_path_prefers_explicit_path(self, tmp_path: Path) -> None:
        explicit = tmp_path / "explicit"
        assert _effective_alt_path({b"name": b"ignored"}, tmp_path / "x.torrent", explicit) == explicit

    def test_effective_alt_path_defaults_single_and_multi_file(self, tmp_path: Path) -> None:
        torrent = tmp_path / "payload.torrent"
        assert _effective_alt_path({b"name": b"file.bin"}, torrent, None) == tmp_path
        assert _effective_alt_path({b"name": b"root", b"files": []}, torrent, None) == tmp_path / "root"

    def test_pieces_generator_rejects_negative_resolved_file_size(self, tmp_path: Path) -> None:
        info = {b"name": b"file.bin", b"piece length": 4, b"length": 1}
        with pytest.raises(TorrentError, match="negative file length"):
            list(pieces_generator(info, resolved_files=[(tmp_path / "file.bin", -1)]))

    def test_pieces_generator_wraps_file_read_errors(self, tmp_path: Path) -> None:
        info = {b"name": b"missing.bin", b"piece length": 4, b"length": 4}
        with pytest.raises(TorrentError, match="Error reading file"):
            list(pieces_generator(info, resolved_files=[(tmp_path / "missing.bin", 4)]))

    def test_calculate_total_length_multi_file(self) -> None:
        info = {b"files": [{b"length": 3}, {b"length": 7}]}
        assert calculate_total_length(info) == COMBINED_LENGTH


class TestIncompleteFileHelpers:
    """Prefix validation, resolution, restoration, and filesystem failure paths."""

    @pytest.mark.parametrize("prefix", ["", "bad/prefix", "bad\\prefix", "bad\x00prefix"])
    def test_validate_incomplete_prefix_rejects_unsafe_values(self, prefix: str) -> None:
        with pytest.raises(TorrentError, match="Invalid incomplete-file prefix"):
            _validate_incomplete_prefix(prefix)

    def test_incomplete_prefixes_deduplicates_default(self) -> None:
        assert _incomplete_prefixes("incomplete.") == ("incomplete.",)
        assert _incomplete_prefixes("bad.") == ("bad.", "incomplete.")

    def test_incomplete_candidate_paths_use_custom_then_default_prefix(self, tmp_path: Path) -> None:
        original = tmp_path / "file.bin"
        assert _incomplete_candidate_paths(original, "bad.") == [tmp_path / "bad.file.bin", tmp_path / "incomplete.file.bin"]

    def test_restore_incomplete_file_with_original_mapping(self, tmp_path: Path) -> None:
        original = tmp_path / "file.bin"
        incomplete = tmp_path / "bad.file.bin"
        incomplete.write_bytes(b"data")
        writer = MessageWriter()

        _restore_incomplete_files([(incomplete, 4)], writer, prefix="bad.", original_files=[(original, 4)])

        assert original.read_bytes() == b"data"
        assert not incomplete.exists()
        assert any("Successfully restored 1 incomplete" in message for message in writer.messages)

    def test_restore_incomplete_derives_original_name_without_mapping(self, tmp_path: Path) -> None:
        original = tmp_path / "file.bin"
        incomplete = tmp_path / "incomplete.file.bin"
        incomplete.write_bytes(b"data")
        writer = MessageWriter()

        _restore_incomplete_files([(incomplete, 4)], writer)

        assert original.read_bytes() == b"data"
        assert not incomplete.exists()

    def test_restore_incomplete_dry_run_does_not_rename(self, tmp_path: Path) -> None:
        original = tmp_path / "file.bin"
        incomplete = tmp_path / "incomplete.file.bin"
        incomplete.write_bytes(b"data")
        writer = MessageWriter()

        _restore_incomplete_files([(incomplete, 4)], writer, dry_run=True, original_files=[(original, 4)])

        assert incomplete.exists()
        assert not original.exists()
        assert any("[DRY RUN] Would restore" in message for message in writer.messages)
        assert any("Would restore 1 incomplete" in message for message in writer.messages)

    def test_restore_leaves_file_when_original_already_exists(self, tmp_path: Path) -> None:
        original = tmp_path / "file.bin"
        incomplete = tmp_path / "incomplete.file.bin"
        original.write_bytes(b"original")
        incomplete.write_bytes(b"incomplete")
        writer = MessageWriter()

        _restore_incomplete_files([(incomplete, 10)], writer, original_files=[(original, 10)])

        assert incomplete.exists()
        assert original.read_bytes() == b"original"
        assert writer.messages == ["No incomplete files to restore"]

    def test_restore_reports_rename_failure(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        original = tmp_path / "file.bin"
        incomplete = tmp_path / "incomplete.file.bin"
        incomplete.write_bytes(b"data")
        writer = MessageWriter()
        original_rename = Path.rename

        def failing_rename(self: Path, target: Path) -> Path:
            if self == incomplete:
                raise OSError("permission denied")
            return original_rename(self, target)

        monkeypatch.setattr(Path, "rename", failing_rename)
        _restore_incomplete_files([(incomplete, 4)], writer, original_files=[(original, 4)])

        assert incomplete.exists()
        assert any("Failed to restore" in message for message in writer.messages)
        assert any("No incomplete files to restore" in message for message in writer.messages)

    def test_collect_missing_files_ignores_padding_and_custom_incomplete(self, tmp_path: Path) -> None:
        padding = tmp_path / "pad.bin"
        original = tmp_path / "file.bin"
        custom_incomplete = tmp_path / "bad.file.bin"
        custom_incomplete.write_bytes(b"data")

        missing = _collect_missing_files([(padding, 4), (original, 4)], padding_files={padding}, incomplete_prefix="bad.")

        assert missing == []

    def test_resolve_file_paths_uses_custom_incomplete_candidate(self, tmp_path: Path) -> None:
        original = tmp_path / "file.bin"
        custom_incomplete = tmp_path / "bad.file.bin"
        custom_incomplete.write_bytes(b"data")

        assert _resolve_file_paths([(original, 4)], incomplete_prefix="bad.") == [(custom_incomplete, 4)]

    def test_resolve_file_paths_keeps_padding_entries_without_requiring_files(self, tmp_path: Path) -> None:
        padding = tmp_path / "_____padding_file_0"

        assert _resolve_file_paths([(padding, 4)], padding_files={padding}) == [(padding, 4)]

    def test_collect_file_size_mismatches_reports_expected_and_actual_size(self, tmp_path: Path) -> None:
        file_path = tmp_path / "file.bin"
        file_path.write_bytes(b"ab")

        assert _collect_file_size_mismatches([(file_path, 4)]) == [(file_path, 4, 2)]


class TestPayloadInspection:
    """Pre-hash payload inspection policy decisions."""

    def test_missing_file_aborts_without_continue_on_error(self, tmp_path: Path) -> None:
        missing = tmp_path / "missing.bin"
        context = _verification_context([(missing, 4)])
        pbar = MagicMock()

        status = _inspect_payload_files(context, VerificationOptions(), pbar, "incomplete.")

        assert status.abort_verification is True
        assert status.missing_files == [missing]
        pbar.write.assert_any_call("\nError: The following files are missing:")

    def test_missing_file_can_continue_on_error(self, tmp_path: Path) -> None:
        missing = tmp_path / "missing.bin"
        context = _verification_context([(missing, 4)])
        pbar = MagicMock()

        status = _inspect_payload_files(context, VerificationOptions(continue_on_error=True), pbar, "incomplete.")

        assert status.abort_verification is False
        pbar.write.assert_any_call("\nContinuing despite missing files (--continue-on-error).")

    def test_size_mismatch_aborts_and_marks_file_incomplete(self, tmp_path: Path) -> None:
        file_path = tmp_path / "file.bin"
        file_path.write_bytes(b"ab")
        context = _verification_context([(file_path, 4)])
        pbar = MagicMock()

        status = _inspect_payload_files(context, VerificationOptions(mark_incomplete_prefix="bad."), pbar, "bad.")

        assert status.abort_verification is True
        assert (tmp_path / "bad.file.bin").exists()
        assert not file_path.exists()

    def test_size_mismatch_continues_when_overwrite_repair_is_enabled(self, tmp_path: Path) -> None:
        file_path = tmp_path / "file.bin"
        file_path.write_bytes(b"ab")
        context = _verification_context([(file_path, 4)])
        pbar = MagicMock()

        status = _inspect_payload_files(context, VerificationOptions(overwrite_empty_pieces=True), pbar, "incomplete.")

        assert status.abort_verification is False
        pbar.write.assert_any_call("\nContinuing despite file size mismatches.")


class TestVerifyTorrentOrchestration:
    """Small end-to-end units for verify_torrent decision branches."""

    def test_verify_torrent_success_with_no_progress(self, tmp_path: Path) -> None:
        torrent_path, _ = _write_single_file_torrent(tmp_path, b"abcd")

        assert verify_torrent(torrent_path, options=VerificationOptions(no_progress=True)) is True

    def test_verify_torrent_uses_tqdm_progress_by_default(self, tmp_path: Path) -> None:
        torrent_path, _ = _write_single_file_torrent(tmp_path, b"abcd")
        progress = MagicMock()

        with patch("check_by_torrent.check_by_torrent.tqdm", return_value=progress) as tqdm_factory:
            assert verify_torrent(torrent_path) is True

        tqdm_factory.assert_called_once()
        progress.update.assert_called_with(4)

    def test_verify_torrent_restores_incomplete_after_success(self, tmp_path: Path) -> None:
        torrent_path, payload_path = _write_single_file_torrent(tmp_path, b"abcd")
        incomplete = payload_path.with_name(f"incomplete.{payload_path.name}")
        payload_path.rename(incomplete)

        assert verify_torrent(torrent_path, options=VerificationOptions(no_progress=True, restore_incomplete=True)) is True
        assert payload_path.read_bytes() == b"abcd"
        assert not incomplete.exists()

    def test_verify_torrent_marks_final_size_mismatch_incomplete(self, tmp_path: Path) -> None:
        torrent_path, payload_path = _write_single_file_torrent(tmp_path, b"abcd")
        payload_path.write_bytes(b"abcdEXTRA")

        assert verify_torrent(torrent_path, options=VerificationOptions(no_progress=True, continue_on_error=True, mark_incomplete_prefix="bad.")) is False
        assert not payload_path.exists()
        assert (tmp_path / "bad.payload.bin").read_bytes() == b"abcdEXTRA"

    def test_verify_torrent_rejects_invalid_incomplete_prefix(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        torrent_path, _ = _write_single_file_torrent(tmp_path, b"abcd")

        assert verify_torrent(torrent_path, options=VerificationOptions(no_progress=True, incomplete_prefix="bad/prefix")) is False
        assert "Invalid incomplete-file prefix" in capsys.readouterr().err

    def test_verify_torrent_orphan_mode_skips_hashing(self, tmp_path: Path) -> None:
        torrent_path, _, payload_path = _write_multi_file_torrent(tmp_path)

        result = verify_torrent(torrent_path, options=VerificationOptions(list_orphans=True))

        assert result is True
        assert payload_path.read_bytes() == b"corrupt"

    def test_verify_torrent_missing_torrent_file(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        assert verify_torrent(tmp_path / "missing.torrent") is False
        assert "Torrent file not found" in capsys.readouterr().err

    def test_prepare_verification_context_raises_for_missing_file(self, tmp_path: Path) -> None:
        with pytest.raises(TorrentError, match="Torrent file not found"):
            _prepare_verification_context(tmp_path / "missing.torrent", None)

    def test_verify_torrent_handles_torrent_error(self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
        monkeypatch.setattr("check_by_torrent.check_by_torrent._prepare_verification_context", MagicMock(side_effect=TorrentError("bad torrent")))

        assert verify_torrent("anything.torrent") is False
        assert "bad torrent" in capsys.readouterr().err

    def test_verify_torrent_handles_unexpected_error(self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
        monkeypatch.setattr("check_by_torrent.check_by_torrent._prepare_verification_context", MagicMock(side_effect=RuntimeError("boom")))

        assert verify_torrent("anything.torrent") is False
        assert "Error during verification: boom" in capsys.readouterr().err


class TestOrphanHandling:
    """Orphan-mode validation, reporting, and deletion outcomes."""

    def _context(self, root: Path, *, multi_file: bool = True) -> VerificationContext:
        expected = root / "expected.bin"
        info: dict[bytes, object] = {b"name": b"root"}
        if multi_file:
            info[b"files"] = [{b"path": [b"expected.bin"], b"length": 4}]
        return _verification_context([(expected, 4)], info)

    def test_orphan_handling_disabled_is_successful(self, tmp_path: Path) -> None:
        context = self._context(tmp_path)
        assert _handle_orphaned_files(context, tmp_path, MessageWriter(), options=VerificationOptions()) is True

    def test_orphan_handling_rejects_single_file_torrent(self, tmp_path: Path) -> None:
        context = self._context(tmp_path, multi_file=False)
        writer = MessageWriter()

        assert _handle_orphaned_files(context, tmp_path, writer, options=VerificationOptions(list_orphans=True)) is False
        assert any("only available for multi-file torrents" in message for message in writer.messages)

    def test_orphan_handling_warns_when_root_is_missing(self, tmp_path: Path) -> None:
        root = tmp_path / "missing"
        writer = MessageWriter()

        assert _handle_orphaned_files(self._context(root), root, writer, options=VerificationOptions(list_orphans=True)) is False
        assert any("does not exist" in message for message in writer.messages)

    def test_orphan_handling_warns_when_root_is_not_directory(self, tmp_path: Path) -> None:
        root = tmp_path / "root"
        root.write_bytes(b"not a directory")
        writer = MessageWriter()

        assert _handle_orphaned_files(self._context(root), root, writer, options=VerificationOptions(list_orphans=True)) is False
        assert any("is not a directory" in message for message in writer.messages)

    def test_orphan_handling_reports_no_orphans(self, tmp_path: Path) -> None:
        root = tmp_path / "root"
        root.mkdir()
        (root / "expected.bin").write_bytes(b"data")
        writer = MessageWriter()

        assert _handle_orphaned_files(self._context(root), root, writer, options=VerificationOptions(list_orphans=True)) is True
        assert "\nNo orphaned files detected." in writer.messages

    def test_orphan_handling_lists_orphans(self, tmp_path: Path) -> None:
        root = tmp_path / "root"
        root.mkdir()
        (root / "expected.bin").write_bytes(b"data")
        orphan = root / "orphan.bin"
        orphan.write_bytes(b"orphan")
        writer = MessageWriter()

        assert _handle_orphaned_files(self._context(root), root, writer, options=VerificationOptions(list_orphans=True)) is True
        assert orphan.exists()
        assert "\nOrphaned files detected:" in writer.messages
        assert any(str(orphan) in message for message in writer.messages)

    def test_orphan_handling_delete_dry_run_keeps_files(self, tmp_path: Path) -> None:
        root = tmp_path / "root"
        root.mkdir()
        (root / "expected.bin").write_bytes(b"data")
        orphan = root / "orphan.bin"
        orphan.write_bytes(b"orphan")
        writer = MessageWriter()

        assert _handle_orphaned_files(self._context(root), root, writer, options=VerificationOptions(delete_orphans=True, dry_run=True)) is True
        assert orphan.exists()
        assert any("[DRY RUN] Would delete orphaned file" in message for message in writer.messages)
        assert any("[DRY RUN] Would remove 1 orphaned file." == message for message in writer.messages)

    def test_orphan_handling_delete_removes_files(self, tmp_path: Path) -> None:
        root = tmp_path / "root"
        root.mkdir()
        (root / "expected.bin").write_bytes(b"data")
        orphan = root / "orphan.bin"
        orphan.write_bytes(b"orphan")
        writer = MessageWriter()

        assert _handle_orphaned_files(self._context(root), root, writer, options=VerificationOptions(delete_orphans=True)) is True
        assert not orphan.exists()
        assert any("Removed 1 orphaned file." == message for message in writer.messages)


class TestRenameIncompleteFailureModes:
    """Dry-run and filesystem-error behavior when marking files incomplete."""

    def test_rename_incomplete_dry_run_does_not_modify_file(self, tmp_path: Path) -> None:
        file_path = tmp_path / "file.bin"
        file_path.write_bytes(b"data")
        writer = MessageWriter()

        _rename_incomplete_file(file_path, "bad.", writer, dry_run=True)

        assert file_path.exists()
        assert not (tmp_path / "bad.file.bin").exists()
        assert any("[DRY RUN] Would rename" in message for message in writer.messages)

    def test_rename_incomplete_reports_os_error(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        file_path = tmp_path / "file.bin"
        file_path.write_bytes(b"data")
        writer = MessageWriter()
        original_rename = Path.rename

        def failing_rename(self: Path, target: Path) -> Path:
            if self == file_path:
                raise OSError("permission denied")
            return original_rename(self, target)

        monkeypatch.setattr(Path, "rename", failing_rename)
        _rename_incomplete_file(file_path, "bad.", writer)

        assert file_path.exists()
        assert any("Failed to rename" in message for message in writer.messages)
