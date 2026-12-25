use crate::metainfo::EntryKind;
use crate::model::PayloadFile;

/// One file's contribution to a piece: `len` bytes starting at
/// `file_offset` inside `files[file_index]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Contribution {
    pub file_index: usize,
    pub file_offset: u64,
    pub len: u64,
    pub kind: EntryKind,
}

/// Minimal span view of a file table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileSpan {
    pub offset: u64,
    pub length: u64,
    pub kind: EntryKind,
}

impl From<&PayloadFile> for FileSpan {
    fn from(file: &PayloadFile) -> Self {
        Self {
            offset: file.offset,
            length: file.length,
            kind: file.kind,
        }
    }
}

/// Logical length of the piece at `index`.
pub fn piece_length_at(
    piece_length: u64,
    total_length: u64,
    index: usize,
    total_pieces: usize,
) -> u64 {
    if total_pieces == 0 {
        return 0;
    }
    if index + 1 < total_pieces {
        return piece_length;
    }
    let remainder = total_length % piece_length;
    if remainder == 0 {
        piece_length
    } else {
        remainder
    }
}

/// Sequential cursor that maps each piece's byte range onto the ordered
/// spans. Reuses the caller's contribution buffer.
pub struct PieceCursor<'a> {
    spans: &'a [FileSpan],
    file_index: usize,
    offset_in_file: u64,
}

impl<'a> PieceCursor<'a> {
    pub fn new(spans: &'a [FileSpan]) -> Self {
        Self {
            spans,
            file_index: 0,
            offset_in_file: 0,
        }
    }

    /// Fill `out` with the contributions covering the next `piece_size`
    /// bytes of the piece stream. Zero-length entries are skipped
    /// transparently.
    pub fn advance(&mut self, piece_size: u64, out: &mut Vec<Contribution>) {
        out.clear();
        let mut remaining = piece_size;
        while remaining > 0 && self.file_index < self.spans.len() {
            let file = &self.spans[self.file_index];
            let available = file.length - self.offset_in_file;
            let take = remaining.min(available);
            if take > 0 {
                out.push(Contribution {
                    file_index: self.file_index,
                    file_offset: self.offset_in_file,
                    len: take,
                    kind: file.kind,
                });
            }
            remaining -= take;
            if take == available {
                self.file_index += 1;
                self.offset_in_file = 0;
            } else {
                self.offset_in_file += take;
            }
        }
    }
}

/// Compute the contributions of an arbitrary piece index without walking
/// the table from the start. Used by parallel readers.
pub fn contributions_at(
    spans: &[FileSpan],
    piece_length: u64,
    total_length: u64,
    total_pieces: usize,
    index: usize,
    out: &mut Vec<Contribution>,
) {
    out.clear();
    let size = piece_length_at(piece_length, total_length, index, total_pieces);
    if size == 0 || spans.is_empty() {
        return;
    }
    let start = index as u64 * piece_length;
    let end = start + size;

    // First entry whose data ends after `start`. Zero-length entries never
    // satisfy this because their end equals their start.
    let mut i = spans.partition_point(|f| f.offset + f.length <= start);
    while i < spans.len() {
        let file = &spans[i];
        if file.offset >= end {
            break;
        }
        let contrib_start = start.max(file.offset);
        let contrib_end = end.min(file.offset + file.length);
        if contrib_end > contrib_start {
            out.push(Contribution {
                file_index: i,
                file_offset: contrib_start - file.offset,
                len: contrib_end - contrib_start,
                kind: file.kind,
            });
        }
        i += 1;
    }
}

/// Non-padding bytes covered by a contribution list.
pub fn physical_length(contributions: &[Contribution]) -> u64 {
    contributions
        .iter()
        .filter(|c| c.kind == EntryKind::Payload)
        .map(|c| c.len)
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spans(lengths: &[(u64, EntryKind)]) -> Vec<FileSpan> {
        let mut offset = 0;
        lengths
            .iter()
            .map(|(len, kind)| {
                let span = FileSpan {
                    offset,
                    length: *len,
                    kind: *kind,
                };
                offset += len;
                span
            })
            .collect()
    }

    #[test]
    fn cross_file_piece_splits() {
        let table = spans(&[(5, EntryKind::Payload), (7, EntryKind::Payload)]);
        let mut out = Vec::new();
        contributions_at(&table, 4, 12, 3, 1, &mut out);
        assert_eq!(
            out,
            vec![
                Contribution {
                    file_index: 0,
                    file_offset: 4,
                    len: 1,
                    kind: EntryKind::Payload
                },
                Contribution {
                    file_index: 1,
                    file_offset: 0,
                    len: 3,
                    kind: EntryKind::Payload
                },
            ]
        );
    }

    #[test]
    fn zero_length_entries_are_skipped() {
        let table = spans(&[
            (3, EntryKind::Payload),
            (0, EntryKind::Payload),
            (5, EntryKind::Payload),
        ]);
        let mut out = Vec::new();
        contributions_at(&table, 4, 8, 2, 0, &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(out[1].file_index, 2);
        assert_eq!(out[1].len, 1);
    }

    #[test]
    fn cursor_matches_random_access() {
        let table = spans(&[
            (3, EntryKind::Payload),
            (0, EntryKind::Payload),
            (2, EntryKind::Padding),
            (9, EntryKind::Payload),
        ]);
        let total: u64 = table.iter().map(|f| f.length).sum();
        let piece_length = 4;
        let pieces = total.div_ceil(piece_length) as usize;
        let mut cursor = PieceCursor::new(&table);
        let mut sequential = Vec::new();
        let mut random = Vec::new();
        for index in 0..pieces {
            let size = piece_length_at(piece_length, total, index, pieces);
            cursor.advance(size, &mut sequential);
            contributions_at(&table, piece_length, total, pieces, index, &mut random);
            assert_eq!(sequential, random, "piece {index}");
        }
    }

    #[test]
    fn last_piece_uses_remainder() {
        assert_eq!(piece_length_at(16384, 5, 0, 1), 5);
        assert_eq!(piece_length_at(4, 8, 1, 2), 4);
        assert_eq!(piece_length_at(4, 10, 2, 3), 2);
        assert_eq!(piece_length_at(4, 0, 0, 0), 0);
    }
}
