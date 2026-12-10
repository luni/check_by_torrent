#!/usr/bin/env python3
"""Check torrent file integrity by verifying piece hashes.

This module provides functionality to verify that the downloaded files of a torrent
match the hashes specified in the .torrent file. It supports both single-file and
multi-file torrents, with progress reporting and detailed error messages.
"""

import hashlib
import os
import sys
from collections.abc import Collection, Generator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, TypeAlias, Union, cast, runtime_checkable

import bencodepy
from tqdm import tqdm


@runtime_checkable
class _ProgressBar(Protocol):
    """Protocol for progress bar implementations."""

    def update(self, n: int) -> None:
        """Update progress by n bytes."""
        ...

    def set_postfix(self, **kwargs: object) -> None:
        """Set postfix text."""
        ...

    def write(self, msg: str) -> None:
        """Write a message."""
        ...

    def __enter__(self) -> "_ProgressBar":
        """Context manager entry."""
        ...

    def __exit__(self, *args: object) -> None:
        """Context manager exit."""
        ...


# Simple progress indicator for --no-progress option
class SimpleProgress:
    def __init__(self, total: int) -> None:
        self.total = total
        self.current = 0

    def __enter__(self) -> "SimpleProgress":
        return self

    def __exit__(self, *args: object) -> None:
        _ = args  # Mark as intentionally unused
        pass

    def update(self, n: int) -> None:
        self.current += n

    def set_postfix(self, **kwargs: object) -> None:
        _ = kwargs  # Mark as intentionally unused
        pass

    def write(self, msg: str) -> None:
        print(msg)


# Constants
KB = 1024
MB = KB * 1024
GB = MB * 1024
TB = GB * 1024
PB = TB * 1024

SHA1_LENGTH = 20
MAX_DISPLAY_FILENAME_LENGTH = 20

# Type aliases

StrPath: TypeAlias = str | os.PathLike[str]
BytesOrStrPath: TypeAlias = bytes | StrPath
TorrentInfo = Mapping[bytes, Any]
FileList = list[tuple[Path, int]]


@dataclass(frozen=True)
class VerificationContext:
    """Prepared data required for verifying torrent pieces."""

    info: TorrentInfo
    piece_hashes: list[bytes]
    total_length: int  # includes padding bytes
    display_length: int  # excludes padding bytes
    display_name: str
    files: FileList
    padding_files: dict[Path, int]
    effective_alt_path: BytesOrStrPath | None = None


class PieceFileTracker:
    """Track which files contribute to each piece as we iterate."""

    def __init__(self, files: FileList) -> None:
        self._files = files
        self._index = 0
        self._offset = 0

    def advance_with_offsets(self, piece_size: int) -> list[tuple[Path, int, int]]:
        if piece_size == 0 or not self._files:
            return []

        contributions: list[tuple[Path, int, int]] = []
        remaining = piece_size
        index = self._index
        offset = self._offset

        while remaining > 0 and index < len(self._files):
            file_path, file_size = self._files[index]
            available = file_size - offset
            take = min(remaining, available)

            if take > 0:
                contributions.append((file_path, take, offset))

            remaining -= take
            if take == available:
                index += 1
                offset = 0
            else:
                offset += take

        self._index = index
        self._offset = offset
        return contributions

    def advance(self, piece_size: int) -> list[tuple[Path, int]]:
        offset_contributions = self.advance_with_offsets(piece_size)
        contributions: list[tuple[Path, int]] = []
        for file_path, size, _ in offset_contributions:
            if contributions and contributions[-1][0] == file_path:
                prev_path, prev_size = contributions[-1]
                contributions[-1] = (prev_path, prev_size + size)
            else:
                contributions.append((file_path, size))
        return contributions


class TorrentError(Exception):
    """Base exception for torrent-related errors."""

    pass


def _coerce_path(path_value: BytesOrStrPath) -> Path:
    """Convert bytes/str/PathLike inputs to a Path."""

    if isinstance(path_value, bytes):
        return Path(os.fsdecode(path_value))
    return Path(path_value)


def _is_unsafe_path_component(component: str) -> bool:
    return (
        not component
        or component in {".", ".."}
        or "/" in component
        or "\\" in component
        or "\x00" in component
        or (len(component) > 1 and component[1] == ":" and component[0].isalpha())
    )


def _decode_path_component(value: object, description: str) -> str:
    if isinstance(value, bytes):
        try:
            component = value.decode("utf-8")
        except UnicodeDecodeError as e:
            raise TorrentError(f"Invalid torrent info: invalid UTF-8 in {description}") from e
    elif isinstance(value, str):
        component = value
    else:
        raise TorrentError(f"Invalid torrent info: invalid {description}")

    if _is_unsafe_path_component(component):
        raise TorrentError(f"Invalid torrent info: unsafe {description}: {component!r}")
    return component


def _ensure_path_within_directory(path: Path, directory: Path) -> None:
    try:
        resolved_path = path.resolve()
        resolved_directory = directory.resolve()
    except (OSError, RuntimeError) as e:
        raise TorrentError(f"Invalid torrent info: unable to resolve path {path}: {e}") from e

    if resolved_path != resolved_directory and resolved_directory not in resolved_path.parents:
        raise TorrentError(f"Invalid torrent info: path escapes download directory: {path}")


def _torrent_file_path(base_path: Path, file_info: Mapping[bytes, Any]) -> Path:
    path_parts = file_info[b"path"]
    if not isinstance(path_parts, list) or not path_parts:
        raise TorrentError("Invalid torrent info: invalid file path")
    segments = [Path(_decode_path_component(part, "file path component")) for part in path_parts]
    file_path = base_path.joinpath(*segments)
    _ensure_path_within_directory(file_path, base_path)
    return file_path


def _validated_length(value: object, description: str) -> int:
    try:
        length = int(cast(Any, value))
    except (TypeError, ValueError) as e:
        raise TorrentError(f"Invalid torrent info: invalid {description}") from e
    if length < 0:
        raise TorrentError(f"Invalid torrent info: negative {description}")
    return length


def _is_padding_file(file_info: Mapping[bytes, Any]) -> bool:
    """Return True if a multi-file entry is a BEP47 padding file."""

    attrs = file_info.get(b"attr")
    if isinstance(attrs, bytes) and b"p" in attrs:
        return True
    if isinstance(attrs, str) and "p" in attrs:
        return True

    try:
        path_parts = file_info.get(b"path")
        if isinstance(path_parts, list) and path_parts:
            last = path_parts[-1]
            if isinstance(last, bytes):
                last_str = last.decode("utf-8", errors="replace")
            else:
                last_str = str(last)
            if last_str.startswith("_____padding_file_"):
                return True
    except Exception:
        return False

    return False


def _get_padding_files(info: TorrentInfo, alt_file: BytesOrStrPath | None = None) -> dict[Path, int]:
    """Return the resolved Paths and lengths for padding entries in a multi-file torrent."""

    padding: dict[Path, int] = {}
    if b"files" not in info:
        return padding

    try:
        name = _decode_path_component(info[b"name"], "torrent name")
        base_path = _coerce_path(alt_file) if alt_file else Path(name)
        for file_info in info[b"files"]:
            if not _is_padding_file(file_info):
                continue
            padding_path = _torrent_file_path(base_path, file_info)
            padding[padding_path] = _validated_length(file_info[b"length"], "file length")
    except KeyError as e:
        raise TorrentError("Invalid torrent info") from e

    return padding


def _padding_path_set(padding_files: Mapping[Path, int] | Collection[Path] | None) -> set[Path]:
    """Return a set of padding file paths from various collection types."""

    if padding_files is None:
        return set()
    if isinstance(padding_files, Mapping):
        return set(padding_files.keys())
    return set(padding_files)


def _physical_length(contributions: list[tuple[Path, int]], padding_paths: set[Path]) -> int:
    """Return the number of bytes in contributions that belong to real files."""

    return sum(length for path, length in contributions if path not in padding_paths)


def get_files(info: TorrentInfo, alt_file: BytesOrStrPath | None = None) -> FileList:
    """Get list of files with their sizes from torrent info.

    Args:
        info: The 'info' dictionary from the torrent file
        alt_file: Alternative file or directory path to use instead of the one in the torrent

    Returns:
        List of tuples containing (file_path, file_size)

    Raises:
        TorrentError: If the torrent info is invalid

    """
    files: FileList = []
    try:
        name = _decode_path_component(info[b"name"], "torrent name")
        if b"files" in info:  # Multi-file torrent
            base_path = _coerce_path(alt_file) if alt_file else Path(name)
            for file_info in info[b"files"]:
                file_path = _torrent_file_path(base_path, file_info)
                files.append((file_path, _validated_length(file_info[b"length"], "file length")))
        else:  # Single file torrent
            if alt_file is None:
                file_path = Path(name)
                _ensure_path_within_directory(file_path, Path.cwd())
            else:
                alt_path = _coerce_path(alt_file)
                if alt_path.is_dir():
                    file_path = alt_path / name
                    _ensure_path_within_directory(file_path, alt_path)
                else:
                    file_path = alt_path
            files.append((file_path, _validated_length(info[b"length"], "file length")))
        return files
    except KeyError as e:
        raise TorrentError("Invalid torrent info") from e


def _effective_alt_path(info: TorrentInfo, torrent_path: str | os.PathLike, alt_path: BytesOrStrPath | None) -> BytesOrStrPath:
    if alt_path is not None:
        return alt_path

    torrent_parent = Path(torrent_path).parent
    if b"files" in info:
        name = _decode_path_component(info[b"name"], "torrent name")
        return torrent_parent / name
    return torrent_parent


def _fill_piece_with_zeros(piece: bytearray, count: int, piece_length: int) -> Generator[bytes, None, None]:
    remaining_in_fill = count
    while remaining_in_fill > 0:
        remaining = piece_length - len(piece)
        chunk_len = min(remaining, remaining_in_fill)
        piece.extend(b"\x00" * chunk_len)
        remaining_in_fill -= chunk_len

        if len(piece) == piece_length:
            yield bytes(piece)
            piece.clear()


def pieces_generator(
    info: TorrentInfo, alt_file: BytesOrStrPath | None = None, resolved_files: FileList | None = None, missing_files: set[Path] | None = None
) -> Generator[bytes, None, None]:
    """Generate pieces from downloaded file(s) based on torrent info.

    Args:
        info: The 'info' dictionary from the torrent file
        alt_file: Alternative file or directory path to use instead of the one in the torrent
        resolved_files: Pre-resolved file list (if None, will use get_files to resolve)
        missing_files: Set of file paths that are missing and should be treated as zeros

    Yields:
        bytes: The next piece of data from the file(s)

    Raises:
        TorrentError: If there's an error reading the files

    """
    try:
        piece_length = int(info[b"piece length"])
    except (KeyError, TypeError, ValueError) as e:
        raise TorrentError("Invalid torrent info: missing or invalid piece length") from e
    if piece_length <= 0:
        raise TorrentError("Invalid torrent info: piece length must be positive")

    piece = bytearray()
    files = resolved_files if resolved_files is not None else get_files(info, alt_file)
    padding_files = _get_padding_files(info, alt_file)
    if missing_files is None:
        missing_files = set()

    for file_path, file_size in files:
        if file_size < 0:
            raise TorrentError(f"Invalid torrent info: negative file length for {file_path}")

        if file_path in padding_files:
            yield from _fill_piece_with_zeros(piece, padding_files.get(file_path, file_size), piece_length)
            continue

        if file_path in missing_files:
            yield from _fill_piece_with_zeros(piece, file_size, piece_length)
            continue

        try:
            with file_path.open("rb") as f:
                remaining_in_file = file_size
                while remaining_in_file > 0:
                    remaining = piece_length - len(piece)
                    chunk = f.read(min(remaining, remaining_in_file))
                    if not chunk:
                        yield from _fill_piece_with_zeros(piece, remaining_in_file, piece_length)
                        break

                    piece.extend(chunk)
                    remaining_in_file -= len(chunk)

                    if len(piece) == piece_length:
                        yield bytes(piece)
                        piece.clear()
        except OSError as e:
            raise TorrentError(f"Error reading file {file_path}: {e}") from e

    if piece:
        yield bytes(piece)


def calculate_total_length(info: TorrentInfo) -> int:
    """Calculate the total length of all files in the torrent.

    Args:
        info: The 'info' dictionary from the torrent file

    Returns:
        int: Total size in bytes of all files in the torrent

    Raises:
        TorrentError: If the torrent info is invalid

    """
    try:
        if b"length" in info:
            return int(info[b"length"])
        return sum(int(f[b"length"]) for f in info[b"files"])
    except (KeyError, ValueError) as e:
        raise TorrentError("Invalid torrent info: missing or invalid length") from e


def human_readable_size(size: int) -> str:
    """Convert size in bytes to human readable format.

    Args:
        size: Size in bytes

    Returns:
        str: Human readable size string (e.g., "1.5 MB")

    """
    size_float = float(size)
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if abs(size_float) < KB:
            return f"{size_float:3.1f} {unit}"
        size_float /= KB
    return f"{size_float:.1f} PB"


class _Writer(Protocol):
    def write(self, message: str) -> None: ...


class _PlainWriter:
    """Minimal writer proxy to reuse orphan handling without tqdm."""

    def write(self, message: str) -> None:
        print(message)


class _TqdmWriter:
    """Writer adapter for tqdm progress bars."""

    def __init__(self, pbar: tqdm | SimpleProgress) -> None:
        self.pbar = pbar

    def write(self, message: str) -> None:
        self.pbar.write(message)


@dataclass
class VerificationOptions:
    """Options for torrent verification."""

    list_orphans: bool = False
    delete_orphans: bool = False
    continue_on_error: bool = False
    mark_incomplete_prefix: str | None = None
    restore_incomplete: bool = False
    dry_run: bool = False
    no_progress: bool = False
    overwrite_empty_pieces: bool = False
    incomplete_prefix: str | None = None


@dataclass
class PieceVerificationOptions:
    """Options for piece verification."""

    continue_on_hash_mismatch: bool = False
    mark_incomplete_prefix: str | None = None
    resolved_files: list[tuple[Path, int]] | None = None
    allow_length_mismatch: bool = False
    missing_files: set[Path] | None = None
    dry_run: bool = False
    overwrite_empty_pieces: bool = False


@dataclass
class PayloadFileStatus:
    """File presence and size information collected before piece verification."""

    resolved_files: list[tuple[Path, int]]
    missing_files: list[Path]
    abort_verification: bool


def _inspect_payload_files(
    context: VerificationContext,
    options: VerificationOptions,
    pbar: Union[tqdm, "SimpleProgress"],
    incomplete_prefix: str,
) -> PayloadFileStatus:
    resolved_files = _resolve_file_paths(context.files, padding_files=context.padding_files, incomplete_prefix=incomplete_prefix)
    missing_files = _collect_missing_files(context.files, padding_files=context.padding_files, incomplete_prefix=incomplete_prefix)
    if missing_files:
        _report_missing_files(pbar, missing_files)
        if not options.continue_on_error:
            return PayloadFileStatus(resolved_files, missing_files, abort_verification=True)
        pbar.write("\nContinuing despite missing files (--continue-on-error).")

    size_mismatches = _collect_file_size_mismatches(
        resolved_files,
        padding_files=context.padding_files,
        missing_files=set(missing_files),
    )
    abort_verification = False
    if size_mismatches:
        _report_file_size_mismatches(pbar, size_mismatches)
        if not options.continue_on_error and not options.overwrite_empty_pieces:
            if options.mark_incomplete_prefix:
                _mark_files_incomplete([path for path, _, _ in size_mismatches], options.mark_incomplete_prefix, pbar, options.dry_run)
            abort_verification = True
        else:
            pbar.write("\nContinuing despite file size mismatches.")

    return PayloadFileStatus(resolved_files, missing_files, abort_verification)


def verify_torrent(
    torrent_path: str | os.PathLike,
    alt_path: BytesOrStrPath | None = None,
    options: VerificationOptions | None = None,
) -> bool:
    """Verify the integrity of a torrent download.

    Args:
        torrent_path: Path to the .torrent file
        alt_path: Alternative path to the downloaded files
        options: Verification options (if None, uses defaults)

    Returns:
        bool: True if verification succeeded, False otherwise

    """
    if options is None:
        options = VerificationOptions()
    try:
        context = _prepare_verification_context(torrent_path, alt_path)
        orphan_mode = options.list_orphans or options.delete_orphans
        if orphan_mode:
            return _handle_orphaned_files(
                context,
                context.effective_alt_path,
                _PlainWriter(),
                options=options,
            )

        if options.incomplete_prefix is not None:
            incomplete_prefix = options.incomplete_prefix
        elif options.mark_incomplete_prefix is not None:
            incomplete_prefix = options.mark_incomplete_prefix
        else:
            incomplete_prefix = "incomplete."
        _validate_incomplete_prefix(incomplete_prefix)
        display_total = context.display_length

        # Create progress bar or simple text output
        if options.no_progress:
            pbar = SimpleProgress(display_total)
        else:
            pbar = tqdm(
                total=display_total,
                unit="B",
                unit_scale=True,
                unit_divisor=1024,
                desc=f"Verifying {context.display_name[:30]}",
                bar_format="{l_bar}{bar}| {n_fmt}/{total_fmt} [{elapsed}<{remaining}, {rate_fmt}{postfix}]",
            )

        with pbar:
            file_status = _inspect_payload_files(context, options, pbar, incomplete_prefix)
            if file_status.abort_verification:
                return False
            resolved_files = file_status.resolved_files
            missing_files = file_status.missing_files

            piece_options = PieceVerificationOptions(
                continue_on_hash_mismatch=options.continue_on_error,
                mark_incomplete_prefix=options.mark_incomplete_prefix,
                resolved_files=resolved_files,
                allow_length_mismatch=options.continue_on_error,
                missing_files=set(missing_files) if missing_files else None,
                dry_run=options.dry_run,
                overwrite_empty_pieces=options.overwrite_empty_pieces,
            )
            hashes_ok = _verify_pieces_with_context(
                context,
                context.effective_alt_path,
                pbar,
                piece_options=piece_options,
            )

            final_size_mismatches = _collect_file_size_mismatches(
                resolved_files,
                padding_files=context.padding_files,
                missing_files=set(missing_files),
            )
            verification_ok = hashes_ok and not missing_files and not final_size_mismatches
            if final_size_mismatches and options.mark_incomplete_prefix:
                _mark_files_incomplete([path for path, _, _ in final_size_mismatches], options.mark_incomplete_prefix, pbar, options.dry_run)

            # Restore incomplete files if verification succeeded and restore option is enabled
            if verification_ok and options.restore_incomplete:
                writer = _TqdmWriter(pbar)
                _restore_incomplete_files(resolved_files, writer, options.dry_run, prefix=incomplete_prefix, original_files=context.files)

        return verification_ok
    except TorrentError as e:
        print(f"Error: {e}", file=sys.stderr)
        return False
    except Exception as e:
        print(f"\nError during verification: {e}", file=sys.stderr)
        return False


def _prepare_verification_context(torrent_path: str | os.PathLike, alt_path: BytesOrStrPath | None) -> VerificationContext:
    torrent_file = Path(torrent_path)
    if not torrent_file.is_file():
        raise TorrentError(f"Torrent file not found: {torrent_path}")

    with torrent_file.open("rb") as f:
        metainfo = cast(dict[bytes, Any], bencodepy.decode(f.read()))

    info = cast(TorrentInfo, metainfo[b"info"])
    pieces = info[b"pieces"]
    piece_hashes = [pieces[i : i + SHA1_LENGTH] for i in range(0, len(pieces), SHA1_LENGTH)]
    total_length = calculate_total_length(info)
    name = _decode_path_component(info[b"name"], "torrent name")
    effective_alt_path = _effective_alt_path(info, torrent_file, alt_path)
    files = get_files(info, effective_alt_path)
    padding_files = _get_padding_files(info, effective_alt_path)
    display_length = max(total_length - sum(padding_files.values()), 0)
    return VerificationContext(
        info=info,
        piece_hashes=piece_hashes,
        total_length=total_length,
        display_length=display_length,
        display_name=name,
        files=files,
        padding_files=padding_files,
        effective_alt_path=effective_alt_path,
    )


def _validate_incomplete_prefix(prefix: str) -> None:
    if not prefix or "/" in prefix or "\\" in prefix or "\x00" in prefix:
        raise TorrentError("Invalid incomplete-file prefix")


def _incomplete_prefixes(prefix: str) -> tuple[str, ...]:
    return tuple(dict.fromkeys((prefix, "incomplete.")))


def _incomplete_candidate_paths(file_path: Path, prefix: str) -> list[Path]:
    return [file_path.with_name(f"{candidate_prefix}{file_path.name}") for candidate_prefix in _incomplete_prefixes(prefix)]


def _restore_incomplete_files(
    resolved_files: list[tuple[Path, int]],
    writer: _Writer,
    dry_run: bool = False,
    *,
    prefix: str = "incomplete.",
    original_files: list[tuple[Path, int]] | None = None,
) -> None:
    """Restore incomplete files to their original names if hashes match."""
    restored_count = 0

    for index, (resolved_path, _) in enumerate(resolved_files):
        original_path = original_files[index][0] if original_files is not None and index < len(original_files) else None
        if original_path is not None and resolved_path == original_path:
            continue
        matching_prefix = next((candidate for candidate in _incomplete_prefixes(prefix) if resolved_path.name.startswith(candidate)), None)
        if matching_prefix is None:
            continue
        if original_path is None:
            original_path = resolved_path.with_name(resolved_path.name[len(matching_prefix) :])

        # Check if original file is missing and incomplete file exists
        if not original_path.exists() and resolved_path.exists():
            if dry_run:
                writer.write(f"[DRY RUN] Would restore: {resolved_path} -> {original_path}")
                restored_count += 1
            else:
                try:
                    # Rename incomplete file back to original name
                    resolved_path.rename(original_path)
                    writer.write(f"Restored incomplete file: {resolved_path} -> {original_path}")
                    restored_count += 1
                except OSError as exc:
                    writer.write(f"Failed to restore {resolved_path}: {exc}")

    if restored_count > 0:
        action = "Would restore" if dry_run else "Successfully restored"
        writer.write(f"{action} {restored_count} incomplete file(s)")
    else:
        writer.write("No incomplete files to restore")


def _collect_missing_files(
    files: list[tuple[Path, int]],
    *,
    padding_files: Mapping[Path, int] | Collection[Path] | None = None,
    incomplete_prefix: str = "incomplete.",
) -> list[Path]:
    """Return a list of missing files, checking for incomplete variants."""
    missing_files = []
    padding = _padding_path_set(padding_files)
    for file_path, _ in files:
        if file_path in padding:
            continue
        if not file_path.exists():
            # Check if incomplete.$file exists instead, but only if parent directory exists
            if file_path.parent.exists():
                incomplete_paths = _incomplete_candidate_paths(file_path, incomplete_prefix)
                if any(path.exists() for path in incomplete_paths):
                    # File exists but is incomplete - report as mismatched, not missing
                    continue
            missing_files.append(file_path)
    return missing_files


def _resolve_file_paths(
    files: list[tuple[Path, int]],
    *,
    padding_files: Mapping[Path, int] | Collection[Path] | None = None,
    incomplete_prefix: str = "incomplete.",
) -> list[tuple[Path, int]]:
    """Resolve file paths, using incomplete variants when original files are missing."""
    resolved_files = []
    padding = _padding_path_set(padding_files)
    for file_path, file_size in files:
        if file_path in padding:
            resolved_files.append((file_path, file_size))
            continue
        if not file_path.exists():
            # Check if parent directory exists before trying incomplete file
            if file_path.parent.exists():
                # Try to use an incomplete variant
                incomplete_path = next((path for path in _incomplete_candidate_paths(file_path, incomplete_prefix) if path.exists()), None)
                if incomplete_path is not None:
                    _ensure_path_within_directory(incomplete_path, file_path.parent)
                    resolved_files.append((incomplete_path, file_size))
                else:
                    resolved_files.append((file_path, file_size))
            else:
                # Parent directory doesn't exist, keep original path (will be treated as missing)
                resolved_files.append((file_path, file_size))
        else:
            resolved_files.append((file_path, file_size))
    return resolved_files


def _report_missing_files(pbar: Union[tqdm, "SimpleProgress"], missing_files: list[Path]) -> None:
    pbar.write("\nError: The following files are missing:")
    for path in missing_files:
        pbar.write(f"  - {path}")


def _mark_files_incomplete(paths: list[Path], prefix: str, pbar: Union[tqdm, "SimpleProgress"], dry_run: bool) -> None:
    writer = _TqdmWriter(pbar)
    renamed_files: set[Path] = set()
    for path in paths:
        _rename_incomplete_file(path, prefix, writer, renamed_files, dry_run)


def _collect_file_size_mismatches(
    files: list[tuple[Path, int]],
    *,
    padding_files: Mapping[Path, int] | Collection[Path] | None = None,
    missing_files: set[Path] | None = None,
) -> list[tuple[Path, int, int]]:
    mismatches: list[tuple[Path, int, int]] = []
    padding = _padding_path_set(padding_files)
    missing = missing_files or set()
    for file_path, expected_size in files:
        if file_path in padding or file_path in missing or not file_path.exists():
            continue
        try:
            actual_size = file_path.stat().st_size
        except OSError:
            continue
        if actual_size != expected_size:
            mismatches.append((file_path, expected_size, actual_size))
    return mismatches


def _report_file_size_mismatches(pbar: Union[tqdm, "SimpleProgress"], mismatches: list[tuple[Path, int, int]]) -> None:
    pbar.write("\nError: The following files have incorrect sizes:")
    for path, expected_size, actual_size in mismatches:
        pbar.write(f"  - {path}: expected {human_readable_size(expected_size)}, found {human_readable_size(actual_size)}")


@dataclass(frozen=True)
class PieceWorkItem:
    """Precomputed metadata for one torrent piece."""

    index: int
    expected_hash: bytes
    expected_length: int
    offset_contributions: list[tuple[Path, int, int]]
    piece_paths: list[Path]
    physical_length: int


@dataclass
class PieceVerificationState:
    """Mutable state shared by piece verification helpers."""

    bytes_processed: int = 0
    verification_failed: bool = False
    renamed_files: set[Path] = field(default_factory=set)
    reported_hash_mismatches: set[Path] = field(default_factory=set)


def _build_piece_work_item(
    tracker: PieceFileTracker,
    piece_index: int,
    expected_hash: bytes,
    context: VerificationContext,
    padding_paths: set[Path],
) -> PieceWorkItem:
    piece_length = int(context.info[b"piece length"])
    total_pieces = len(context.piece_hashes)
    expected_piece_len = _piece_length_for_index(piece_length, context.total_length, piece_index, total_pieces)
    offset_contributions = tracker.advance_with_offsets(expected_piece_len)
    piece_contributions = [(path, size) for path, size, _ in offset_contributions]
    return PieceWorkItem(
        index=piece_index,
        expected_hash=expected_hash,
        expected_length=expected_piece_len,
        offset_contributions=offset_contributions,
        piece_paths=[path for path, _ in piece_contributions],
        physical_length=_physical_length(piece_contributions, padding_paths),
    )


def _read_next_generated_piece(piece_data: Generator[bytes, None, None], pbar: Union[tqdm, "SimpleProgress"]) -> bytes | None:
    try:
        return next(piece_data)
    except StopIteration:
        pbar.write("\nError: Ran out of data while hashing pieces")
        return None


def _should_skip_missing_piece(piece_paths: list[Path], piece_options: PieceVerificationOptions) -> bool:
    if not piece_options.missing_files or not piece_options.continue_on_hash_mismatch:
        return False
    return any(path in piece_options.missing_files for path in piece_paths)


def _piece_length_is_valid(
    actual_length: int,
    piece_info: PieceWorkItem,
    piece_options: PieceVerificationOptions,
    pbar: Union[tqdm, "SimpleProgress"],
) -> bool:
    if piece_options.allow_length_mismatch or actual_length == piece_info.expected_length:
        return True
    pbar.write(
        f"\nError: Piece {piece_info.index} expected {human_readable_size(piece_info.expected_length)} but read {human_readable_size(actual_length)}",
    )
    return False


def _attempt_zero_piece_repair(
    piece_info: PieceWorkItem,
    piece_options: PieceVerificationOptions,
    padding_paths: set[Path],
    writer: _Writer,
    actual_hash: bytes,
) -> tuple[bool, bytes]:
    if not piece_options.overwrite_empty_pieces or not _is_zero_piece_hash(piece_info.expected_hash, piece_info.expected_length):
        return False, actual_hash

    writer.write(f"\nOverwriting piece {piece_info.index} with zeros (should be empty but contains data)")
    overwrite_success = _overwrite_piece_with_zeros(
        piece_info.offset_contributions,
        writer,
        piece_options.dry_run,
        padding_files=padding_paths,
    )
    if not overwrite_success or piece_options.dry_run:
        return False, actual_hash

    try:
        repaired_piece = _read_piece_from_contributions(piece_info.offset_contributions, padding_paths, piece_options.missing_files)
        repaired_hash = hashlib.sha1(repaired_piece).digest()
    except TorrentError as e:
        writer.write(f"Error re-reading piece {piece_info.index} after overwrite: {e}")
        return False, actual_hash

    if repaired_hash == piece_info.expected_hash:
        writer.write(f"Piece {piece_info.index} successfully overwritten and verified")
        return True, repaired_hash

    writer.write(f"Piece {piece_info.index} overwrite failed - hash still doesn't match")
    return False, repaired_hash


def _report_piece_hash_mismatch(
    piece_info: PieceWorkItem,
    actual_hash: bytes,
    piece_options: PieceVerificationOptions,
    state: PieceVerificationState,
    writer: _Writer,
) -> None:
    files_with_mismatch = [path for path in piece_info.piece_paths if path not in state.reported_hash_mismatches]
    if files_with_mismatch:
        report = HashMismatchReport(
            pbar=writer,
            piece_index=piece_info.index,
            piece_files=files_with_mismatch,  # Only report files not previously reported
            expected_hash=piece_info.expected_hash,
            actual_hash=actual_hash,
            mark_incomplete_prefix=piece_options.mark_incomplete_prefix,
            renamed_files=state.renamed_files,
            dry_run=piece_options.dry_run,
        )
        _report_hash_mismatch(report)

    for file_path in piece_info.piece_paths:
        state.reported_hash_mismatches.add(file_path)


def _finish_piece_verification(
    state: PieceVerificationState,
    total_length: int,
    piece_options: PieceVerificationOptions,
    pbar: Union[tqdm, "SimpleProgress"],
) -> bool:
    pbar.set_postfix(file="")
    if state.bytes_processed != total_length and not piece_options.allow_length_mismatch:
        pbar.write(
            f"\nError: Expected {human_readable_size(total_length)} but processed {human_readable_size(state.bytes_processed)}",
        )
        return False
    return not state.verification_failed


def _verify_pieces_with_context(
    context: VerificationContext,
    alt_path: BytesOrStrPath | None,
    pbar: Union[tqdm, "SimpleProgress"],
    *,
    piece_options: PieceVerificationOptions,
) -> bool:
    files_to_track = piece_options.resolved_files if piece_options.resolved_files is not None else context.files
    tracker = PieceFileTracker(files_to_track)
    padding_paths = _padding_path_set(context.padding_files)
    state = PieceVerificationState()
    writer = _TqdmWriter(pbar)
    piece_data = pieces_generator(context.info, alt_path, resolved_files=files_to_track, missing_files=piece_options.missing_files)

    for piece_index, expected_hash in enumerate(context.piece_hashes):
        piece_info = _build_piece_work_item(tracker, piece_index, expected_hash, context, padding_paths)
        _update_progress_postfix(pbar, piece_info.piece_paths)

        piece = _read_next_generated_piece(piece_data, pbar)
        if piece is None:
            return False

        state.bytes_processed += len(piece)
        pbar.update(piece_info.physical_length)

        # Skip verification for pieces that involve missing files when continuing on error
        if _should_skip_missing_piece(piece_info.piece_paths, piece_options):
            continue
        if not _piece_length_is_valid(len(piece), piece_info, piece_options, pbar):
            return False

        actual_hash = hashlib.sha1(piece).digest()
        if actual_hash == piece_info.expected_hash:
            continue

        repair_succeeded, actual_hash = _attempt_zero_piece_repair(piece_info, piece_options, padding_paths, writer, actual_hash)
        if repair_succeeded:
            continue

        _report_piece_hash_mismatch(piece_info, actual_hash, piece_options, state, writer)
        state.verification_failed = True
        if not piece_options.continue_on_hash_mismatch:
            return False

    return _finish_piece_verification(state, context.total_length, piece_options, pbar)


def _piece_length_for_index(piece_length: int, total_length: int, piece_index: int, total_pieces: int) -> int:
    if total_pieces == 0:
        return 0
    if piece_index < total_pieces - 1:
        return piece_length
    remainder = total_length % piece_length
    return remainder if remainder else piece_length


def _update_progress_postfix(pbar: tqdm | SimpleProgress, piece_files: list[Path]) -> None:
    """Update the progress bar postfix with the current file name."""
    if not piece_files:
        pbar.set_postfix(file="")
        return

    display_name = piece_files[-1].name
    if len(display_name) > MAX_DISPLAY_FILENAME_LENGTH:
        display_name = f"{display_name[:MAX_DISPLAY_FILENAME_LENGTH]}..."
    pbar.set_postfix(file=display_name)


@dataclass
class HashMismatchReport:
    """Data for hash mismatch reporting."""

    pbar: _Writer
    piece_index: int
    piece_files: list[Path]
    expected_hash: bytes
    actual_hash: bytes
    mark_incomplete_prefix: str | None = None
    renamed_files: set[Path] | None = None
    dry_run: bool = False


def _is_zero_piece_hash(piece_hash: bytes, piece_length: int) -> bool:
    """Check if a piece hash corresponds to all-zero content of the given length."""
    zero_data = b"\x00" * piece_length
    return hashlib.sha1(zero_data).digest() == piece_hash


def _read_piece_from_contributions(
    contributions: list[tuple[Path, int, int]],
    padding_paths: set[Path],
    missing_files: set[Path] | None,
) -> bytes:
    missing = missing_files or set()
    piece = bytearray()
    for file_path, size, offset in contributions:
        if size == 0:
            continue
        if file_path in padding_paths or file_path in missing:
            piece.extend(b"\x00" * size)
            continue

        try:
            with file_path.open("rb") as f:
                f.seek(offset)
                remaining = size
                while remaining > 0:
                    chunk = f.read(remaining)
                    if not chunk:
                        piece.extend(b"\x00" * remaining)
                        break
                    piece.extend(chunk)
                    remaining -= len(chunk)
        except OSError as e:
            raise TorrentError(f"Error reading file {file_path}: {e}") from e
    return bytes(piece)


def _overwrite_piece_with_zeros(
    contributions: list[tuple[Path, int, int]],
    writer: _Writer,
    dry_run: bool = False,
    *,
    padding_files: Mapping[Path, int] | Collection[Path] | None = None,
) -> bool:
    """Overwrite a piece region in files with zeros."""
    success = True
    padding_paths = _padding_path_set(padding_files)

    for file_path, size, offset in contributions:
        if size == 0 or file_path in padding_paths:
            continue
        if not file_path.exists():
            writer.write(f"Cannot overwrite missing file: {file_path}")
            success = False
            continue

        try:
            if dry_run:
                writer.write(f"Would overwrite {size} bytes at offset {offset} in {file_path} with zeros")
            else:
                with file_path.open("r+b") as f:
                    f.seek(offset)
                    written = f.write(b"\x00" * size)
                    if written != size:
                        writer.write(f"Error overwriting file {file_path}: wrote {written} of {size} bytes")
                        success = False
                    else:
                        writer.write(f"Overwrote {size} bytes at offset {offset} in {file_path} with zeros")
        except OSError as e:
            writer.write(f"Error overwriting file {file_path}: {e}")
            success = False

    return success


def _report_hash_mismatch(report: HashMismatchReport) -> None:
    """Report a hash mismatch with optional file renaming."""
    report.pbar.write(f"\nError: Hash mismatch at piece {report.piece_index}")
    if not report.piece_files:
        report.pbar.write("No file mapping available for this piece.")
    elif len(report.piece_files) == 1:
        corrupted = report.piece_files[0]
        report.pbar.write(f"Potentially corrupted file: {corrupted}")
        if report.mark_incomplete_prefix:
            _rename_incomplete_file(corrupted, report.mark_incomplete_prefix, report.pbar, report.renamed_files, report.dry_run)
    else:
        report.pbar.write("Piece spans multiple files; potentially corrupted files:")
        for file_path in report.piece_files:
            report.pbar.write(f"  - {file_path}")
        if report.mark_incomplete_prefix:
            for file_path in report.piece_files:
                _rename_incomplete_file(file_path, report.mark_incomplete_prefix, report.pbar, report.renamed_files, report.dry_run)
    report.pbar.write(f"Expected hash: {report.expected_hash.hex()}")
    report.pbar.write(f"Actual hash:   {report.actual_hash.hex()}")


def _rename_incomplete_file(
    file_path: Path,
    prefix: str,
    writer: _Writer,
    renamed_files: set[Path] | None = None,
    dry_run: bool = False,
) -> None:
    if renamed_files is None:
        renamed_files = set()
    if file_path in renamed_files:
        return
    renamed_files.add(file_path)

    if not file_path.exists():
        writer.write(f"Cannot rename missing file: {file_path}")
        return

    if file_path.name.startswith(prefix):
        writer.write(f"File already marked incomplete: {file_path}")
        return

    target = file_path.with_name(f"{prefix}{file_path.name}")
    counter = 1
    while target.exists():
        target = file_path.with_name(f"{prefix}{file_path.name}.{counter}")
        counter += 1

    if dry_run:
        writer.write(f"[DRY RUN] Would rename: {file_path} -> {target}")
    else:
        try:
            file_path.rename(target)
            writer.write(f"Renamed incomplete file to: {target}")
        except OSError as exc:
            writer.write(f"Failed to rename {file_path}: {exc}")


def _handle_orphaned_files(
    context: VerificationContext,
    alt_path: BytesOrStrPath | None,
    writer: _Writer,
    *,
    options: VerificationOptions,
) -> bool:
    if not (options.list_orphans or options.delete_orphans):
        return True
    if b"files" not in context.info:
        writer.write("\nError: Orphan detection is only available for multi-file torrents.")
        return False

    root_path = _resolve_target_root(context.info, alt_path)
    if not root_path.exists():
        writer.write(f"\nWarning: Target folder '{root_path}' does not exist; skipping orphan detection.")
        return False
    if not root_path.is_dir():
        writer.write(f"\nWarning: Target path '{root_path}' is not a directory; skipping orphan detection.")
        return False

    orphans = _identify_orphan_files(root_path, context.files)
    if not orphans:
        writer.write("\nNo orphaned files detected.")
        return True

    if options.list_orphans or options.delete_orphans:
        writer.write("\nOrphaned files detected:")
        for path in orphans:
            writer.write(f"  - {path}")

    if options.delete_orphans:
        deleted = _delete_orphan_files(orphans, writer, dry_run=options.dry_run)
        if options.dry_run:
            writer.write(f"[DRY RUN] Would remove {deleted} orphaned file{'s' if deleted != 1 else ''}.")
        else:
            writer.write(f"Removed {deleted} orphaned file{'s' if deleted != 1 else ''}.")

    return True


def _resolve_target_root(info: TorrentInfo, alt_path: BytesOrStrPath | None) -> Path:
    if alt_path is not None:
        return _coerce_path(alt_path)
    try:
        return Path(info[b"name"].decode("utf-8"))
    except KeyError as e:
        raise TorrentError("Invalid torrent info: missing name") from e


def _identify_orphan_files(root_path: Path, files: FileList) -> list[Path]:
    expected_paths = {_normalize_path(file_path) for file_path, _ in files}
    orphans: list[Path] = []

    for candidate in root_path.rglob("*"):
        if not candidate.is_file():
            continue
        normalized_candidate = _normalize_path(candidate)
        if normalized_candidate not in expected_paths:
            orphans.append(candidate)
    return orphans


def _delete_orphan_files(orphans: list[Path], writer: _Writer, dry_run: bool = False) -> int:
    deleted = 0
    for path in orphans:
        try:
            if dry_run:
                writer.write(f"[DRY RUN] Would delete orphaned file: {path}")
                deleted += 1
            else:
                writer.write(f"Deleting orphaned file: {path}")
                path.unlink()
                deleted += 1
        except OSError as exc:
            writer.write(f"Failed to delete {path}: {exc}")
    return deleted


def _normalize_path(path: Path) -> Path:
    try:
        return path.resolve()
    except OSError:
        return path.absolute()
