use std::collections::BTreeMap;

use crate::bencode::{self, Value};
use crate::error::{Result, TorsumError};
use crate::paths::decode_path_component;

pub const SHA1_LEN: usize = 20;
pub const PADDING_FILE_PREFIX: &str = "_____padding_file_";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EntryKind {
    Payload,
    Padding,
}

#[derive(Debug, Clone)]
pub struct FileSpec {
    pub components: Vec<String>,
    pub length: u64,
    pub kind: EntryKind,
}

#[derive(Debug, Clone)]
pub struct MetaInfo {
    pub name: String,
    pub piece_length: u64,
    pub piece_hashes: Vec<[u8; SHA1_LEN]>,
    pub files: Vec<FileSpec>,
    pub multi_file: bool,
    pub total_length: u64,
    pub display_length: u64,
}

pub fn parse_metainfo(data: &[u8]) -> Result<MetaInfo> {
    let root = match bencode::decode(data)? {
        Value::Dict(dict) => dict,
        _ => {
            return Err(TorsumError::invalid_info(
                "top-level value is not a dictionary",
            ));
        }
    };
    let info = match get(&root, b"info") {
        Some(Value::Dict(dict)) => dict,
        Some(_) => return Err(TorsumError::invalid_info("'info' is not a dictionary")),
        None => return Err(TorsumError::invalid_info("missing 'info' dictionary")),
    };

    let v2_only = matches!(get(info, b"meta version"), Some(Value::Integer(2)))
        || get(info, b"file tree").is_some();

    let name = match get(info, b"name") {
        Some(Value::Bytes(bytes)) => decode_path_component(bytes, "torrent name")?,
        Some(_) => return Err(TorsumError::invalid_info("invalid torrent name")),
        None => return Err(TorsumError::invalid_info("missing torrent name")),
    };

    // v2-only torrents lack a v1 file inventory; hybrids still carry
    // 'length' or 'files' and continue through v1 validation below.
    if v2_only && get(info, b"length").is_none() && get(info, b"files").is_none() {
        return Err(TorsumError::invalid_info(
            "BitTorrent v2-only torrents are not supported",
        ));
    }

    let piece_length = match get(info, b"piece length") {
        Some(Value::Integer(value)) if *value > 0 => *value as u64,
        Some(Value::Integer(_)) => {
            return Err(TorsumError::invalid_info("piece length must be positive"));
        }
        Some(_) => return Err(TorsumError::invalid_info("invalid piece length")),
        None => return Err(TorsumError::invalid_info("missing piece length")),
    };

    let pieces = match get(info, b"pieces") {
        Some(Value::Bytes(bytes)) => bytes,
        Some(_) => return Err(TorsumError::invalid_info("invalid 'pieces' field")),
        None => {
            if v2_only {
                return Err(TorsumError::invalid_info(
                    "BitTorrent v2-only torrents are not supported",
                ));
            }
            return Err(TorsumError::invalid_info("missing 'pieces' field"));
        }
    };
    if pieces.len() % SHA1_LEN != 0 {
        return Err(TorsumError::invalid_info(
            "'pieces' length is not a multiple of 20",
        ));
    }
    let mut piece_hashes = Vec::with_capacity(pieces.len() / SHA1_LEN);
    for chunk in pieces.chunks_exact(SHA1_LEN) {
        let mut hash = [0u8; SHA1_LEN];
        hash.copy_from_slice(chunk);
        piece_hashes.push(hash);
    }

    let has_files = get(info, b"files").is_some();
    let has_length = get(info, b"length").is_some();
    if has_files && has_length {
        return Err(TorsumError::invalid_info(
            "both 'length' and 'files' are present",
        ));
    }

    let (files, multi_file) = if has_files {
        let entries = match get(info, b"files") {
            Some(Value::List(list)) if !list.is_empty() => list,
            Some(Value::List(_)) => {
                return Err(TorsumError::invalid_info("'files' list is empty"));
            }
            _ => return Err(TorsumError::invalid_info("'files' is not a list")),
        };
        (parse_file_list(entries)?, true)
    } else if has_length {
        let length = validated_length(get(info, b"length"), "file length")?;
        (
            vec![FileSpec {
                components: vec![name.clone()],
                length,
                kind: EntryKind::Payload,
            }],
            false,
        )
    } else if v2_only {
        return Err(TorsumError::invalid_info(
            "BitTorrent v2-only torrents are not supported",
        ));
    } else {
        return Err(TorsumError::invalid_info("missing 'length' or 'files'"));
    };

    check_path_conflicts(&files)?;

    let mut total_length = 0u64;
    let mut display_length = 0u64;
    for file in &files {
        total_length = total_length
            .checked_add(file.length)
            .ok_or_else(|| TorsumError::invalid_info("total length overflow"))?;
        if file.kind == EntryKind::Payload {
            display_length = display_length
                .checked_add(file.length)
                .ok_or_else(|| TorsumError::invalid_info("total length overflow"))?;
        }
    }

    // Piece-range arithmetic computes `piece_index * piece_length +
    // piece_size` per piece; the largest value is bounded by
    // total_length + piece_length, so that sum must not overflow.
    if total_length.checked_add(piece_length).is_none() {
        return Err(TorsumError::invalid_info(
            "total length too large for piece arithmetic",
        ));
    }

    let expected_pieces = total_length.div_ceil(piece_length);
    if piece_hashes.len() as u64 != expected_pieces {
        return Err(TorsumError::invalid_info(format!(
            "'pieces' contains {} hashes but {} are required",
            piece_hashes.len(),
            expected_pieces
        )));
    }

    Ok(MetaInfo {
        name,
        piece_length,
        piece_hashes,
        files,
        multi_file,
        total_length,
        display_length,
    })
}

fn get<'a>(dict: &'a BTreeMap<Vec<u8>, Value>, key: &[u8]) -> Option<&'a Value> {
    dict.get(key)
}

fn validated_length(value: Option<&Value>, description: &str) -> Result<u64> {
    match value {
        Some(Value::Integer(v)) if *v >= 0 => Ok(*v as u64),
        Some(Value::Integer(_)) => {
            Err(TorsumError::invalid_info(format!("negative {description}")))
        }
        _ => Err(TorsumError::invalid_info(format!("invalid {description}"))),
    }
}

fn is_padding_entry(dict: &BTreeMap<Vec<u8>, Value>, last_component: &[u8]) -> bool {
    if let Some(Value::Bytes(attrs)) = dict.get(b"attr".as_slice()) {
        if attrs.contains(&b'p') {
            return true;
        }
    }
    let text = String::from_utf8_lossy(last_component);
    text.starts_with(PADDING_FILE_PREFIX)
}

fn parse_file_list(entries: &[Value]) -> Result<Vec<FileSpec>> {
    let mut files = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let Value::Dict(dict) = entry else {
            return Err(TorsumError::invalid_info(format!(
                "file entry {index} is not a dictionary"
            )));
        };
        let length = validated_length(dict.get(b"length".as_slice()), "file length")?;
        let path = match dict.get(b"path".as_slice()) {
            Some(Value::List(parts)) if !parts.is_empty() => parts,
            _ => {
                return Err(TorsumError::invalid_info(format!(
                    "invalid file path in entry {index}"
                )));
            }
        };
        let mut components = Vec::with_capacity(path.len());
        for part in path {
            match part {
                Value::Bytes(bytes) => {
                    components.push(decode_path_component(bytes, "file path component")?)
                }
                _ => {
                    return Err(TorsumError::invalid_info(format!(
                        "invalid file path component in entry {index}"
                    )));
                }
            }
        }
        let kind = if is_padding_entry(dict, components.last().unwrap().as_bytes()) {
            EntryKind::Padding
        } else {
            EntryKind::Payload
        };
        files.push(FileSpec {
            components,
            length,
            kind,
        });
    }
    Ok(files)
}

/// Reject duplicate real paths, file/directory prefix conflicts and
/// real/padding collisions. Identical virtual padding paths are allowed.
fn check_path_conflicts(files: &[FileSpec]) -> Result<()> {
    check_conflicts_in(files.iter().map(|f| (&f.components, f.kind)), false)?;
    // Case-insensitive filesystems (APFS, NTFS, default macOS/Windows
    // setups) cannot hold two files whose names differ only in case, and
    // Unicode-fold mismatches mean the check is best-effort rather than
    // exact. Without it both entries resolve to one on-disk file and
    // verification would compare overlapping data.
    #[cfg(any(windows, target_os = "macos"))]
    {
        let folded: Vec<Vec<String>> = files
            .iter()
            .map(|f| f.components.iter().map(|c| c.to_lowercase()).collect())
            .collect();
        check_conflicts_in(folded.iter().zip(files.iter().map(|f| f.kind)), true)?;
    }
    Ok(())
}

fn check_conflicts_in<'a>(
    entries: impl Iterator<Item = (&'a Vec<String>, EntryKind)>,
    case_folded: bool,
) -> Result<()> {
    let mut ordered: Vec<(&Vec<String>, EntryKind)> = entries.collect();
    ordered.sort();
    let what = if case_folded { "case-insensitive " } else { "" };
    for pair in ordered.windows(2) {
        let (a, kind_a) = pair[0];
        let (b, kind_b) = pair[1];
        if a == b {
            if kind_a == EntryKind::Padding && kind_b == EntryKind::Padding {
                continue;
            }
            return Err(TorsumError::invalid_info(format!(
                "conflicting {what}file path: {}",
                b.join("/")
            )));
        }
        if b.starts_with(a) {
            return Err(TorsumError::invalid_info(format!(
                "file path {} conflicts with {}directory {}",
                b.join("/"),
                what,
                a.join("/")
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn torrent(info: &[u8]) -> Vec<u8> {
        let mut data = b"d4:infod".to_vec();
        data.extend_from_slice(info);
        data.extend_from_slice(b"ee");
        data
    }

    #[test]
    fn single_file_torrent() {
        let data = torrent(
            b"4:name4:test6:lengthi5e12:piece lengthi16384e6:pieces20:\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14",
        );
        let meta = parse_metainfo(&data).unwrap();
        assert!(!meta.multi_file);
        assert_eq!(meta.total_length, 5);
        assert_eq!(meta.piece_hashes.len(), 1);
        assert_eq!(meta.files[0].components, ["test"]);
    }

    #[test]
    fn rejects_hash_count_mismatch_and_v2() {
        let bad = torrent(
            b"4:name4:test6:lengthi5e12:piece lengthi16384e6:pieces40:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        );
        assert!(parse_metainfo(&bad).is_err());

        let v2 = torrent(b"4:name4:test9:file treele12:meta versioni2e");
        assert!(parse_metainfo(&v2).is_err());
    }

    #[test]
    fn rejects_piece_arithmetic_overflow() {
        // total_length = u64::MAX with piece_length = 1: one hash per
        // byte is impossible to encode, but the overflow guard must fire
        // before piece count arithmetic wraps. Use piece_length 2 so the
        // hash count can technically match.
        let pieces = vec![0u8; 20];
        let mut info =
            b"4:name4:test6:lengthi18446744073709551615e12:piece lengthi2e7:pieces".to_vec();
        info.extend_from_slice(format!("{}:", pieces.len()).as_bytes());
        info.extend_from_slice(&pieces);
        let data = torrent(&info);
        assert!(parse_metainfo(&data).is_err());
    }

    #[test]
    fn detects_padding_by_attr_and_name() {
        let data = torrent(
            b"5:filesld4:attr1:p6:lengthi4e4:pathl11:padding.txteed6:lengthi4e4:pathl23:_____padding_file_0.txteed6:lengthi4e4:pathl8:data.txteee4:name4:root12:piece lengthi4e6:pieces60:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        );
        let meta = parse_metainfo(&data).unwrap();
        assert_eq!(meta.files[0].kind, EntryKind::Padding);
        assert_eq!(meta.files[1].kind, EntryKind::Padding);
        assert_eq!(meta.files[2].kind, EntryKind::Payload);
        assert_eq!(meta.display_length, 4);
        assert_eq!(meta.total_length, 12);
    }

    #[test]
    fn rejects_conflicting_paths_but_allows_repeated_padding() {
        let conflict = torrent(
            b"5:filesld6:lengthi1e4:pathl1:aeed6:lengthi1e4:pathl1:a1:beee4:name4:root12:piece lengthi4e6:pieces20:aaaaaaaaaaaaaaaaaaaa",
        );
        assert!(parse_metainfo(&conflict).is_err());

        let padding_dup = torrent(
            b"5:filesld4:attr1:p6:lengthi1e4:pathl1:peed4:attr1:p6:lengthi1e4:pathl1:peed6:lengthi1e4:pathl1:beee4:name4:root12:piece lengthi4e6:pieces20:aaaaaaaaaaaaaaaaaaaa",
        );
        let meta = parse_metainfo(&padding_dup).unwrap();
        assert_eq!(meta.files.len(), 3);
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn case_variant_paths_conflict_on_case_insensitive_platforms() {
        let files = vec![
            FileSpec {
                components: vec!["File.bin".to_string()],
                length: 1,
                kind: EntryKind::Payload,
            },
            FileSpec {
                components: vec!["file.bin".to_string()],
                length: 1,
                kind: EntryKind::Payload,
            },
        ];
        assert!(check_path_conflicts(&files).is_err());
    }
}
